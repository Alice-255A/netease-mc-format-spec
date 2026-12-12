# -*- coding: utf-8 -*-
"""网易 Rotor（转子）密码参考实现 + 动态脚本 `.mcp` 解包

来源与适用范围
--------------
本文件是网易客户端 `Rotor` 转子密码的纯 Python 移植（128 位状态随机数 +
6 个 256 元置换转子 + 位置推进），用于解密 **动态脚本 `.mcp`**（内部是
zlib 压缩的 pyc）。

**它不是** `90 1D 30 01` 单文件加密包装所用的算法——已实测排除：
以包装头里的 key-id 及其各种派生（原始/去横线/hex 字节/md5/固定模板）作 key，
都无法把包装载荷解成 PNG/JSON。两套算法互不相同，请勿混用。

移植时保留了 Go 版本的若干细节，否则结果会不一致：
  * 运算符优先级：`(k << 3) | (k >> 13) + ki` 在 Go 中按左结合解析为
    `(((k << 3) | (k >> 13)) + ki)`；
  * 16 位截断后再做 `int16 -> int32` 的**符号扩展**作为随机数种子；
  * 整数除法向零截断（`x/177` 与 `x%177`）；
  * Fisher-Yates 置换后 `d[e[0]] = 0` 的收尾。

已验证：对本地 `ec_gun_script.mcp` 解包可得到 zlib 流并成功解压出 pyc 数据。
本文件不含任何游戏数据。
"""

from __future__ import annotations

import math
import struct
import sys
import zlib
from pathlib import Path
from typing import List, Optional, Sequence, Tuple

MCPK_MAGIC = b"MCPK"
SIZE = 256
SIZE_MASK = SIZE - 1

# 动态脚本 `.mcp` 使用的固定 key 模板（由三段字符串拼接而成）
_ASDF_DN = "j2h56ogodh3sk"
_ASDF_DT = "=dziaq;"
_ASDF_DF = '|`o=5v7!"-276'
SCRIPT_KEY = (
    _ASDF_DN * 4
    + (_ASDF_DT + _ASDF_DN + _ASDF_DF) * 5
    + "$@"
    + _ASDF_DT * 7
    + _ASDF_DF * 2
    + "&]`"
)
SCRIPT_ROTORS = 6


def _i16(value: int) -> int:
    value &= 0xFFFF
    return value - 0x10000 if value >= 0x8000 else value


def _trunc_div(a: int, b: int) -> int:
    """向零截断的整数除法（与 Go 的 / 一致）。"""
    q = abs(a) // abs(b)
    return q if (a < 0) == (b < 0) else -q


class Rotor:
    """网易 Rotor 转子密码。`n_rotors` 一般取 6。"""

    def __init__(self, n_rotors: int, key: str | bytes):
        self.rotors = int(n_rotors)
        self.size = SIZE
        self.mask = SIZE_MASK
        self.e_rotor = [0] * (self.rotors * SIZE)
        self.d_rotor = [0] * (self.rotors * SIZE)
        self.positions = [0] * self.rotors
        self.advances = [0] * self.rotors
        self.inited = False
        self.key: List[int] = []
        self.seed: List[int] = []
        self.set_key(key)

    # ---- key / seed -------------------------------------------------
    def set_key(self, key: str | bytes) -> None:
        if isinstance(key, str):
            key = key.encode("latin1")
        k1, k2, k3, k4, k5 = 995, 576, 767, 671, 463
        for ch in key:
            ki = ch & 0xFF
            k1 = (((k1 << 3) | (k1 >> 13)) + ki) & 0xFFFF
            k2 = (((k2 << 3) | (k2 >> 13)) ^ ki) & 0xFFFF
            k3 = (((k3 << 3) | (k3 >> 13)) - ki) & 0xFFFF
            k4 = (ki - ((k4 << 3) | (k4 >> 13))) & 0xFFFF
            k5 = (((k5 << 3) | (k5 >> 13)) ^ ((~ki) & 0xFFFF)) & 0xFFFF
        self.key = [k1, k2 | 1, k3, k4, k5]
        self._reset_seed()
        self.inited = False

    def _reset_seed(self) -> None:
        self.seed = [_i16(self.key[0]), _i16(self.key[1]), _i16(self.key[2])]

    # ---- Wichmann-Hill 随机数 --------------------------------------
    def random(self) -> float:
        x, y, z = self.seed
        x = 171 * (x - _trunc_div(x, 177) * 177) - 2 * _trunc_div(x, 177)
        y = 172 * (y - _trunc_div(y, 176) * 176) - 35 * _trunc_div(y, 176)
        z = 170 * (z - _trunc_div(z, 178) * 178) - 63 * _trunc_div(z, 178)
        if x < 0:
            x += 30269
        if y < 0:
            y += 30307
        if z < 0:
            z += 30323
        self.seed = [x, y, z]
        term = x / 30269.0 + y / 30307.0 + z / 30323.0
        value = term - math.floor(term)
        return 0.0 if value >= 1.0 else value

    def rand(self, bound: int) -> int:
        return int(math.floor(self.random() * float(bound))) % int(bound)

    # ---- 转子构造 ---------------------------------------------------
    def _permute(self, base: int) -> None:
        i = SIZE
        for j in range(SIZE):
            self.e_rotor[base + j] = j
        while i >= 2:
            q = self.rand(i)
            i -= 1
            j = self.e_rotor[base + q]
            self.e_rotor[base + q] = self.e_rotor[base + i]
            self.e_rotor[base + i] = j
            self.d_rotor[base + j] = i
        self.d_rotor[base + self.e_rotor[base]] = 0

    def init(self) -> None:
        self._reset_seed()
        for i in range(self.rotors):
            for j in range(SIZE):
                self.e_rotor[i * SIZE + j] = j
                self.d_rotor[i * SIZE + j] = j
            self.positions[i] = 1
            self.advances[i] = 1
        for i in range(self.rotors):
            self.positions[i] = self.rand(SIZE)
            self.advances[i] = 1 + 2 * self.rand(SIZE // 2)
            self._permute(i * SIZE)
        self.inited = True

    def advance(self) -> None:
        for i in range(self.rotors):
            total = self.positions[i] + self.advances[i]
            self.positions[i] = total & self.mask
            if total >= SIZE and i < self.rotors - 1:
                self.positions[i + 1] = (1 + self.positions[i + 1]) & 0xFF

    # ---- 单字节 -----------------------------------------------------
    def encrypt_byte(self, value: int) -> int:
        out = value
        for i in range(self.rotors):
            out = self.e_rotor[i * SIZE + ((self.positions[i] ^ out) & self.mask)]
        self.advance()
        return out

    def decrypt_byte(self, value: int) -> int:
        out = value
        for i in range(self.rotors - 1, -1, -1):
            out = (self.positions[i] ^ self.d_rotor[i * SIZE + out]) & self.mask
        self.advance()
        return out

    # ---- 区间 -------------------------------------------------------
    def encrypt(self, data: bytes, do_init: bool = True) -> bytes:
        return self._apply(data, do_init, self.encrypt_byte)

    def decrypt(self, data: bytes, do_init: bool = True) -> bytes:
        return self._apply(data, do_init, self.decrypt_byte)

    def _apply(self, data: bytes, do_init: bool, fn) -> bytes:
        if do_init or not self.inited:
            self.init()
        out = bytearray(len(data))
        for i, byte in enumerate(data):
            out[i] = fn(byte)
        return bytes(out)


def reverse_data(data: bytes) -> bytes:
    """动态脚本解压后的收尾变换：前 130 字节 XOR 0x9C，然后整体反转。"""
    buf = bytearray(data)
    for i in range(min(130, len(buf))):
        buf[i] ^= 0x9C
    buf.reverse()
    return bytes(buf)


# ---- 动态脚本 `.mcp` 解包 ------------------------------------------
def _redirect_id() -> Optional[int]:
    """`redirect.mcs` 的特殊 file id（用仓库自带的 f1 哈希计算）。"""
    try:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        from hash_reference import f1  # type: ignore

        return f1(b"redirect.mcs")
    except Exception:
        return None


def parse_dynamic_mcp(data: bytes) -> List[Tuple[int, int, int, int]]:
    """解析动态 `.mcp` 的索引表，返回 [(dir_id, file_id, offset, size), ...]。

    头部布局（小端 u32）：0x0C=目录表起点，0x10=索引表起点，0x14=数据区起点。
    目录表每条 12 字节 (dir_id, dir_off, dir_count)，索引表每条 16 字节
    (file_id, offset, size, extra)，二者偏移均相对各自区起点。
    """
    if len(data) < 0x18 or data[:4] != MCPK_MAGIC:
        raise ValueError("不是 MCPK 容器（缺少 MCPK 魔数或长度不足）")
    start, middle, end = struct.unpack_from("<III", data, 0x0C)
    if not (0x18 <= start <= middle <= end <= len(data)):
        raise ValueError(f"头部偏移非法：start={start} middle={middle} end={end}")
    entries: List[Tuple[int, int, int, int]] = []
    for base in range(start, middle - 11, 12):
        dir_id, dir_off, dir_count = struct.unpack_from("<III", data, base)
        if dir_count == 0:
            continue
        table = middle + dir_off
        if table + dir_count * 16 > len(data):
            raise ValueError(f"目录 {dir_id:08x} 的索引表越界")
        for k in range(dir_count):
            file_id, off, size, _extra = struct.unpack_from("<IIII", data, table + k * 16)
            entries.append((dir_id, file_id, off, size))
    return entries


def unpack_dynamic_mcp(data: bytes, verify: bool = True) -> List[Tuple[int, int, bytes]]:
    """解包动态脚本 `.mcp`，返回 [(dir_id, file_id, 原始解密后字节), ...]。

    `verify=True` 时会尝试 zlib 解压（脚本主体）；`redirect.mcs` 属于特例：
    仅把前 4 字节与 `MCPK` 异或，且不做 zlib/反转。
    """
    start, middle, end = struct.unpack_from("<III", data, 0x0C)
    redirect = _redirect_id()
    results: List[Tuple[int, int, bytes]] = []
    for dir_id, file_id, off, size in parse_dynamic_mcp(data):
        blob = data[end + off:end + off + size]
        if len(blob) != size:
            raise ValueError(f"文件 {file_id:08x} 数据越界（需要 {size} 字节）")
        if redirect is not None and file_id == redirect:
            buf = bytearray(blob)
            for i, ch in enumerate(MCPK_MAGIC):
                buf[i] ^= ch
            results.append((dir_id, file_id, bytes(buf)))
            continue
        plain = Rotor(SCRIPT_ROTORS, SCRIPT_KEY).decrypt(blob)
        if not verify:
            results.append((dir_id, file_id, plain))
            continue
        try:
            unzipped = zlib.decompress(plain)
        except zlib.error as exc:
            raise ValueError(f"文件 {file_id:08x} 解密后不是 zlib 流：{exc}") from exc
        results.append((dir_id, file_id, reverse_data(unzipped)))
    return results


def _selftest() -> int:
    failures = []

    def check(name: str, cond: bool) -> None:
        print(f"[{'PASS' if cond else 'FAIL'}] {name}")
        if not cond:
            failures.append(name)

    # 转子自洽：加解密互逆
    sample = bytes(range(64))
    encrypted = Rotor(6, "test").encrypt(sample)
    decrypted = Rotor(6, "test").decrypt(encrypted)
    check("转子加解密往返", decrypted == sample)

    # 回归向量（固定 key 与输入，锁定移植细节）
    expected = bytes.fromhex("a0efcb7d86de04452924137e04dcce43")
    check("回归向量", encrypted[:16] == expected)

    # 置换自洽：d[e[x]] == x
    r = Rotor(6, b"test")
    r.init()
    ok = True
    for rotor in range(6):
        base = rotor * SIZE
        for x in range(SIZE):
            if r.d_rotor[base + r.e_rotor[base + x]] != x:
                ok = False
                break
    check("置换互逆", ok)

    # reverse_data
    check("reverse_data 反转", reverse_data(b"\x01\x02\x03") == bytes([0x9F, 0x9E, 0x9D]))

    # 非 MCPK 输入必须抛错
    try:
        parse_dynamic_mcp(b"not-a-mcp-file" + bytes(32))
        check("非 MCPK 抛错", False)
    except ValueError:
        check("非 MCPK 抛错", True)

    print()
    print("自测通过" if not failures else f"自测失败 {len(failures)} 项：{failures}")
    return 0 if not failures else 1


def main(argv: Optional[Sequence[str]] = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(
        description="网易 Rotor 转子密码 + 动态脚本 .mcp 解包工具",
    )
    sub = parser.add_subparsers(dest="command")

    p_unpack = sub.add_parser("unpack", help="解包动态脚本 .mcp")
    p_unpack.add_argument("file", help=".mcp 文件路径")
    p_unpack.add_argument("-o", "--outdir", help="输出目录（默认只打印摘要）")
    p_unpack.set_defaults(func=_cmd_unpack)

    p_self = sub.add_parser("selftest", help="运行内置自测")
    p_self.set_defaults(func=lambda _a: _selftest())

    args = parser.parse_args(list(argv) if argv is not None else None)
    if not getattr(args, "func", None):
        parser.print_help()
        return 2
    return args.func(args)


def _cmd_unpack(args) -> int:
    try:
        data = Path(args.file).read_bytes()
        items = unpack_dynamic_mcp(data)
    except (OSError, ValueError) as exc:
        print(f"解包失败：{exc}", file=sys.stderr)
        return 1
    outdir = Path(args.outdir) if args.outdir else None
    if outdir:
        outdir.mkdir(parents=True, exist_ok=True)
    for dir_id, file_id, blob in items:
        print(f"dir={dir_id:08x} file={file_id:08x} size={len(blob)}"
              f" head={blob[:8].hex(' ')}")
        if outdir:
            (outdir / f"{dir_id:08x}_{file_id:08x}.bin").write_bytes(blob)
    print(f"共 {len(items)} 项")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
