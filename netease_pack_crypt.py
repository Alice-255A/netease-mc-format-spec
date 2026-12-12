# -*- coding: utf-8 -*-
"""网易《我的世界》中国版「单文件加密包装」(`90 1D 30 01`) 解析与校验

本模块处理的是 **MCPK 容器之外** 的另一层包装：网易客户端把行为包/资源包里的
单个文件（json / png / ogg / jpg ...）整体加密成一段带 64 字节头的数据块。
packcache、games/com.netease/behavior_packs 等目录下的文件都是这种形态。

    偏移  长度  含义
    0x00   4    魔数 90 1D 30 01（同族的 80 1D 30 01 用于世界存档 leveldb）
    0x04  36    key-id，ASCII 形式的 uuid，例如 755ecb27-df87-35e2-aa1c-a69e29a94181
    0x28  24    保留字段，实测恒为 0
    0x40   N    载荷 = 加密后的文件内容

已验证的性质（详见 docs/netease-pack-file-encryption.md）：

1. **载荷长度 = 明文长度**：不压缩、不补齐（图标 200 字节 / JSON 115 字节均精确相等）。
2. **逐字节代换式流密码**：c[i] = p[i] XOR k[i]；同一位置、同一明文前缀必得同一密文，
   明文一旦分叉，密文立刻分叉（PNG 文件共享前 19 字节，在第 19 字节 width 处分叉）。
3. **密钥流与「key-id 家族 + 明文前缀」相关**（内容链式），因此 **单组已知明文
   无法解密其它文件**；本模块只做结构解析、首字节推测与已知明文校验。

本模块不实现真正的解密算法（尚未还原到客户端二进制里），也不接触任何游戏资源；
它只提供：
    * 包装头解析
    * 由 key-id 推出的「首字节密钥流常量」表（用于弱校验）
    * 已知明文 → 密钥流 / 一致性校验
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Optional, Union

MAGIC = b"\x90\x1d\x30\x01"
MAGIC_WORLD_DB = b"\x80\x1d\x30\x01"  # 同族：世界存档 leveldb（XOR 固定键 88329851）
MAGIC_ALL = (MAGIC, MAGIC_WORLD_DB)

HEADER_SIZE = 64
KEY_ID_OFFSET = 4
KEY_ID_SIZE = 36
RESERVED_SIZE = 24
PAYLOAD_OFFSET = HEADER_SIZE

# 实测统计得到的 key-id → 首字节密钥流 k[0]
# 说明：该值只由 key-id 决定（与文件内容无关），因为第 0 字节时链式状态尚未更新；
# 它 **不能** 唯一标识家族（755ecb27 与 fbb93894 同为 0xA4），只能作为弱校验。
KEY_FIRST_KEYSTREAM_BYTE = {
    "755ecb27-df87-35e2-aa1c-a69e29a94181": 0xA4,
    "a79b9f8b-5455-3ea7-9e31-37567f85b6aa": 0x3D,
    "6ed5c4a0-a9d1-32ce-b4b5-cd0b84042281": 0xDF,
    "fbb93894-e53c-3c58-a129-00ab060fd6c5": 0xA4,
}

# 已知明文的「首字节」提示：payload[0] XOR k[0]
_FIRST_BYTE_HINTS = {
    0x7B: "JSON 对象（{）",
    0x5B: "JSON 数组（[）",
    0x89: "PNG 图片",
    0x4F: "OGG 音频（OggS）",
    0xFF: "JPEG 图片",
    0x00: "TGA 图片（头首字节=ID length=0）",
    0x44: "DDS 纹理",
    0x52: "RIFF 容器",
    0x50: "PK 压缩包 / PVR",
}


def _classify_plaintext(data: bytes) -> str:
    """粗判明文种类，仅用于校验报告。"""
    if not data:
        return "empty"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if data.startswith(b"OggS"):
        return "ogg"
    if data.startswith(b"\xff\xd8"):
        return "jpg"
    if data.startswith(b"RIFF"):
        return "riff"
    if data.startswith(b"DDS"):
        return "dds"
    if data.startswith(b"PVR"):
        return "pvr"
    if len(data) >= 18 and data[2] in (1, 2, 3, 9, 10, 11):
        return "tga?"
    stripped = data.lstrip(b"\xef\xbb\xbf \t\r\n")
    if stripped[:1] in (b"{", b"["):
        return "json"
    try:
        text = stripped.decode("utf-8")
    except UnicodeDecodeError:
        return "binary"
    return "text" if text else "empty"


@dataclass
class PackHeader:
    """单文件加密包装的解析结果。"""

    magic: bytes
    key_id: str
    key_id_raw: bytes
    reserved: bytes
    payload: bytes

    @property
    def is_ascii_key_id(self) -> bool:
        return all(32 <= b < 127 for b in self.key_id_raw)

    @property
    def payload_size(self) -> int:
        return len(self.payload)

    @property
    def is_world_db(self) -> bool:
        """同族的世界存档库变体（本模块不解密该变体）。"""
        return self.magic == MAGIC_WORLD_DB


def parse_pack_file(data: bytes) -> PackHeader:
    """解析一段单文件加密包装数据，失败时抛出 ValueError 并说明原因。"""
    if len(data) < HEADER_SIZE:
        raise ValueError(
            f"数据只有 {len(data)} 字节，不足 {HEADER_SIZE} 字节的最小头长度"
        )
    magic = data[:4]
    if magic not in MAGIC_ALL:
        raise ValueError(
            f"魔数不匹配：实际 {magic.hex(' ')}, 期望 {MAGIC.hex(' ')}"
            f"（同族世界存档库为 {MAGIC_WORLD_DB.hex(' ')}）"
        )
    key_id_raw = data[KEY_ID_OFFSET:KEY_ID_OFFSET + KEY_ID_SIZE]
    reserved = data[KEY_ID_OFFSET + KEY_ID_SIZE:HEADER_SIZE]
    key_id = key_id_raw.decode("ascii", "replace")
    return PackHeader(
        magic=magic,
        key_id=key_id,
        key_id_raw=key_id_raw,
        reserved=reserved,
        payload=data[PAYLOAD_OFFSET:],
    )


def parse_pack_path(path: Union[str, Path]) -> PackHeader:
    """读取并解析文件。"""
    return parse_pack_file(Path(path).read_bytes())


def family_first_keystream_byte(key_id: str) -> Optional[int]:
    """返回该 key-id 家族的第 0 字节密钥流常量；未知家族返回 None。"""
    return KEY_FIRST_KEYSTREAM_BYTE.get(key_id)


def guess_plaintext_head(hdr: PackHeader) -> Optional[int]:
    """payload[0] XOR k[0]：推测明文首字节；未知家族或空载荷返回 None。"""
    k0 = family_first_keystream_byte(hdr.key_id)
    if k0 is None or not hdr.payload:
        return None
    return hdr.payload[0] ^ k0


def describe_first_byte(value: Optional[int]) -> str:
    if value is None:
        return "未知"
    hint = _FIRST_BYTE_HINTS.get(value)
    text = chr(value) if 32 <= value < 127 else "."
    return f"0x{value:02X} ({text})" + (f" → 疑似 {hint}" if hint else "")


def keystream(hdr: PackHeader, plaintext: bytes) -> bytes:
    """由已知明文对反推密钥流；长度不一致时抛 ValueError。"""
    if len(plaintext) != hdr.payload_size:
        raise ValueError(
            f"明文 {len(plaintext)} 字节与载荷 {hdr.payload_size} 字节不一致；"
            "本包装不压缩、不补齐，长度必须精确相等"
        )
    return bytes(c ^ p for c, p in zip(hdr.payload, plaintext))


@dataclass
class VerifyReport:
    kind: str
    size_cipher: int
    size_plain: int
    size_match: bool
    k0_expected: Optional[int]
    k0_actual: Optional[int]
    k0_match: Optional[bool]
    json_ok: Optional[bool]
    ok: bool
    notes: list

    def format(self) -> str:
        rows = [
            f"明文种类      : {self.kind}",
            f"载荷/明文长度 : {self.size_cipher} / {self.size_plain}"
            f" → {'一致' if self.size_match else '不一致'}",
            "首字节密钥流  : "
            + (
                "未知 key-id"
                if self.k0_expected is None
                else f"期望 0x{self.k0_expected:02X} / 实际 0x{self.k0_actual:02X}"
                f" → {'一致' if self.k0_match else '不一致'}"
            ),
        ]
        if self.json_ok is not None:
            rows.append(f"JSON 解析     : {'通过' if self.json_ok else '失败'}")
        rows.append(f"结论          : {'通过' if self.ok else '不通过'}")
        for note in self.notes:
            rows.append(f"备注          : {note}")
        return "\n".join(rows)


def verify_known_plaintext(hdr: PackHeader, plaintext: bytes) -> VerifyReport:
    """校验「候选明文」是否与密文自洽。

    三条判据：长度精确相等（最灵敏）、首字节密钥流与家族常量一致、明文结构合法。
    """
    notes: list = []
    kind = _classify_plaintext(plaintext)
    size_match = len(plaintext) == hdr.payload_size
    k0_expected = family_first_keystream_byte(hdr.key_id)
    k0_actual = (hdr.payload[0] ^ plaintext[0]) if (hdr.payload and plaintext) else None
    k0_match: Optional[bool] = None
    if k0_expected is not None and k0_actual is not None:
        k0_match = k0_actual == k0_expected

    json_ok: Optional[bool] = None
    if kind == "json":
        try:
            json.loads(plaintext.decode("utf-8"))
            json_ok = True
        except (UnicodeDecodeError, ValueError) as exc:
            json_ok = False
            notes.append(f"JSON 解析失败：{exc}")

    if k0_expected is None:
        notes.append(f"key-id {hdr.key_id!r} 不在已知家族表中，仅做了长度与结构判定")
    if not size_match:
        notes.append(
            "长度不等是最强的错误信号：本包装不压缩、不补齐，候选明文很可能来自其它版本"
        )

    ok = size_match and (k0_match is not False) and (json_ok is not False)
    if k0_match is False:
        ok = False
    return VerifyReport(
        kind=kind,
        size_cipher=hdr.payload_size,
        size_plain=len(plaintext),
        size_match=size_match,
        k0_expected=k0_expected,
        k0_actual=k0_actual,
        k0_match=k0_match,
        json_ok=json_ok,
        ok=ok,
        notes=notes,
    )


def _read_plaintext(path: Union[str, Path]) -> bytes:
    return Path(path).read_bytes()


def _cmd_inspect(args: argparse.Namespace) -> int:
    try:
        hdr = parse_pack_path(args.file)
    except (OSError, ValueError) as exc:
        print(f"解析失败：{exc}", file=sys.stderr)
        return 1

    head = guess_plaintext_head(hdr)
    print(f"文件          : {args.file}")
    print(f"魔数          : {hdr.magic.hex(' ')}"
          + ("（世界存档库变体）" if hdr.is_world_db else ""))
    print(f"key-id        : {hdr.key_id}"
          + ("" if hdr.is_ascii_key_id else "  ← 含非 ASCII 字节"))
    print(f"保留字段      : {hdr.reserved.hex(' ')}"
          f"{'' if set(hdr.reserved) <= {0} else '  ← 非全零，未见于已知样本'}")
    print(f"载荷长度      : {hdr.payload_size}")
    k0 = family_first_keystream_byte(hdr.key_id)
    print(f"首字节密钥流  : {'未知 key-id' if k0 is None else f'0x{k0:02X}'}")
    print(f"明文首字节推测: {describe_first_byte(head)}")
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    try:
        hdr = parse_pack_path(args.file)
    except (OSError, ValueError) as exc:
        print(f"解析失败：{exc}", file=sys.stderr)
        return 1
    try:
        plaintext = _read_plaintext(args.plaintext)
    except OSError as exc:
        print(f"读取明文失败：{exc}", file=sys.stderr)
        return 1
    report = verify_known_plaintext(hdr, plaintext)
    print(report.format())
    return 0 if report.ok else 1


def _cmd_keystream(args: argparse.Namespace) -> int:
    try:
        hdr = parse_pack_path(args.file)
    except (OSError, ValueError) as exc:
        print(f"解析失败：{exc}", file=sys.stderr)
        return 1
    try:
        ks = keystream(hdr, _read_plaintext(args.plaintext))
    except (OSError, ValueError) as exc:
        print(f"计算密钥流失败：{exc}", file=sys.stderr)
        return 1
    if args.output:
        Path(args.output).write_bytes(ks)
        print(f"已写出 {len(ks)} 字节密钥流 → {args.output}")
    else:
        print(ks.hex(" "))
    return 0


def _selftest() -> int:
    failures = []

    def check(name: str, cond: bool) -> None:
        print(f"[{'PASS' if cond else 'FAIL'}] {name}")
        if not cond:
            failures.append(name)

    # 1. 合成一个最小包装并解析（payload 按密文构造：首字节 0xDF 应对应明文 '{'）
    key_id = b"755ecb27-df87-35e2-aa1c-a69e29a94181"
    payload = bytes([0xDF]) + b'"a":1}'
    plaintext = b'{"a":1}'
    blob = MAGIC + key_id + bytes(RESERVED_SIZE) + payload
    hdr = parse_pack_file(blob)
    check("解析：key-id", hdr.key_id == key_id.decode())
    check("解析：载荷", hdr.payload == payload)
    check("解析：保留位为 0", hdr.reserved == bytes(RESERVED_SIZE))

    # 2. 首字节推测：k0=0xA4 → payload[0]=0xDF 应对应 '{'
    check("首字节推测", guess_plaintext_head(hdr) == ord("{"))

    # 3. 校验：长度不等必须失败
    bad = verify_known_plaintext(hdr, b'{"ab":1}')
    check("校验：长度不等判失败", not bad.ok)
    # 4. 校验：长度相同、k0 一致、JSON 合法 → 通过
    good = verify_known_plaintext(hdr, plaintext)
    check("校验：自洽候选通过", good.ok and good.k0_match is True and good.json_ok is True)
    # 5. 校验：k0 不符（首字节错）必须失败
    mismatched = verify_known_plaintext(hdr, b'[' + plaintext[1:])
    check("校验：k0 不符判失败", not mismatched.ok and mismatched.k0_match is False)

    # 5. 错误路径
    try:
        parse_pack_file(b"\x90\x1d")
        check("短数据抛错", False)
    except ValueError:
        check("短数据抛错", True)
    try:
        parse_pack_file(b"XXXX" + key_id + bytes(60))
        check("魔数不符抛错", False)
    except ValueError:
        check("魔数不符抛错", True)

    # 6. 未知家族
    hdr2 = parse_pack_file(MAGIC + b"00000000-0000-0000-0000-000000000000"
                           + bytes(RESERVED_SIZE) + b"{}")
    rep2 = verify_known_plaintext(hdr2, b"{}")
    check("未知家族不误判", rep2.k0_match is None and rep2.ok)

    print()
    print("自测通过" if not failures else f"自测失败 {len(failures)} 项：{failures}")
    return 0 if not failures else 1


def main(argv: Optional[list] = None) -> int:
    parser = argparse.ArgumentParser(
        description="网易《我的世界》单文件加密包装（90 1D 30 01）解析与校验工具",
    )
    sub = parser.add_subparsers(dest="command")

    p_inspect = sub.add_parser("inspect", help="打印包装头信息与明文首字节推测")
    p_inspect.add_argument("file", help="被包装的文件路径")
    p_inspect.set_defaults(func=_cmd_inspect)

    p_verify = sub.add_parser("verify", help="用已知明文校验密文是否自洽")
    p_verify.add_argument("file", help="被包装的文件路径")
    p_verify.add_argument("plaintext", help="候选明文文件路径（长度必须等于载荷长度）")
    p_verify.set_defaults(func=_cmd_verify)

    p_ks = sub.add_parser("keystream", help="由已知明文对反推密钥流")
    p_ks.add_argument("file", help="被包装的文件路径")
    p_ks.add_argument("plaintext", help="已知明文文件路径")
    p_ks.add_argument("-o", "--output", help="输出二进制文件（默认打印 hex）")
    p_ks.set_defaults(func=_cmd_keystream)

    p_self = sub.add_parser("selftest", help="运行内置自测")
    p_self.set_defaults(func=lambda _args: _selftest())

    args = parser.parse_args(argv)
    if not getattr(args, "func", None):
        parser.print_help()
        return 2
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
