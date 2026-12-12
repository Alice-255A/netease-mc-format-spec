# -*- coding: utf-8 -*-
"""PE 静态分析小工具（capstone + pefile）

用途：在网易客户端这类 MSVC 构建里做**符号辅助定位**。开发期构建保留了
RTTI 与 `__FUNCSIG__` 断言字符串，等于一张可用的"伪符号表"，据此可以：

  * 由字符串反查引用点（`lea reg,[rip+x]`）→ 定位所在函数；
  * 线性反汇编函数体，抽取 call 目标与立即数；
  * 查找某个函数的直接调用点。

用法：
    python tools/pe_scan.py find    <pe> <子串>             # 列出含该子串的字符串及偏移
    python tools/pe_scan.py func    <pe> <字符串偏移|VA> [--insns N]
    python tools/pe_scan.py callers <pe> <函数VA>
    python tools/pe_scan.py magic   <pe> <十六进制字节串>   # 搜字节序列

依赖：pip install capstone pefile
"""

from __future__ import annotations

import argparse
import re
import struct
import sys
from pathlib import Path
from typing import List, Optional, Tuple

try:
    import pefile
    from capstone import CS_ARCH_X86, CS_MODE_64, Cs
except ImportError:  # pragma: no cover
    print("需要 capstone 与 pefile：pip install capstone pefile", file=sys.stderr)
    raise


class Bin:
    """最小可用的 PE + 反汇编封装（x64）。"""

    def __init__(self, path: str | Path):
        self.path = str(path)
        self.pe = pefile.PE(self.path, fast_load=True)
        self.base = self.pe.OPTIONAL_HEADER.ImageBase
        self.data = Path(self.path).read_bytes()
        self.secs = [
            (s.Name.rstrip(b"\x00").decode("latin1"), s.VirtualAddress,
             s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData, s.Characteristics)
            for s in self.pe.sections
        ]
        self.md = Cs(CS_ARCH_X86, CS_MODE_64)

    # ---- 地址换算 ---------------------------------------------------
    def ofs2va(self, off: int) -> Optional[int]:
        for _n, va, _vsz, praw, rsz, _c in self.secs:
            if praw <= off < praw + rsz:
                return self.base + va + (off - praw)
        return None

    def va2ofs(self, va: int) -> Optional[int]:
        rva = va - self.base
        for _n, sva, vsz, praw, rsz, _c in self.secs:
            if sva <= rva < sva + max(vsz, rsz):
                return praw + (rva - sva)
        return None

    def text(self) -> Tuple[int, int, int]:
        for name, sva, vsz, praw, rsz, _c in self.secs:
            if name == ".text":
                return self.base + sva, praw, min(vsz, rsz)
        raise RuntimeError("找不到 .text 段")

    # ---- 反汇编 -----------------------------------------------------
    def disasm(self, va: int, count: int = 80):
        off = self.va2ofs(va)
        if off is None:
            return []
        out = []
        for ins in self.md.disasm(self.data[off:off + count * 8], va):
            out.append(ins)
            if len(out) >= count:
                break
        return out

    @staticmethod
    def fmt(ins) -> str:
        return f"0x{ins.address:08x}  {ins.mnemonic:8s} {ins.op_str}"

    # ---- 引用搜索 ---------------------------------------------------
    def find_lea_refs(self, target_va: int, limit: int = 20) -> List[int]:
        """找 `lea r64,[rip+disp]` 且目标等于 target_va 的指令地址。"""
        text_va, praw, size = self.text()
        hits: List[int] = []
        blob = self.data
        for i in range(praw, praw + size - 7):
            if blob[i] == 0x48 and blob[i + 1] == 0x8D and (blob[i + 2] & 0xC7) == 0x05:
                disp = struct.unpack_from("<i", blob, i + 3)[0]
                ins_va = self.ofs2va(i)
                if ins_va is None:
                    continue
                if ins_va + 7 + disp == target_va:
                    hits.append(ins_va)
                    if len(hits) >= limit:
                        break
        return hits

    def find_callees(self, func_va: int, limit: int = 60) -> List[int]:
        """找 `call rel32` 且目标等于 func_va 的调用点。"""
        _text_va, praw, size = self.text()
        blob = self.data
        out: List[int] = []
        for i in range(praw, praw + size - 5):
            if blob[i] == 0xE8:
                rel = struct.unpack_from("<i", blob, i + 1)[0]
                ins_va = self.ofs2va(i)
                if ins_va is None:
                    continue
                if ins_va + 5 + rel == func_va:
                    out.append(ins_va)
                    if len(out) >= limit:
                        break
        return out

    def find_func_start(self, va: int, back: int = 0x800) -> Optional[int]:
        """向前找 `cc cc cc` 填充，返回其后的首个字节（近似函数起点）。"""
        off = self.va2ofs(va)
        if off is None:
            return None
        blob = self.data
        for i in range(off, max(0, off - back), -1):
            if blob[i] == 0xCC and blob[i + 1] == 0xCC and blob[i + 2] == 0xCC:
                return self.ofs2va(i + 1)
        return None

    # ---- 字符串 -----------------------------------------------------
    def strings(self, pattern: bytes = rb"[\x20-\x7e]{8,300}"):
        for m in re.finditer(pattern, self.data):
            yield m.start(), m.group()


def cmd_find(args) -> int:
    b = Bin(args.pe)
    needle = args.substr.encode()
    n = 0
    for off, s in b.strings():
        if needle in s:
            print(f"0x{off:08x}  {s.decode('latin1')[:220]}")
            n += 1
            if n >= args.limit:
                break
    print(f"-- 命中 {n} 条")
    return 0


def cmd_func(args) -> int:
    b = Bin(args.pe)
    val = args.target.lower()
    if val.startswith("0x"):
        va = int(val, 16)
        if va < b.base:            # 给的是文件偏移
            va = b.ofs2va(va)
    else:
        raise SystemExit("目标请用 0x 前缀的偏移或 VA")
    if va is None:
        raise SystemExit("地址换算失败")
    refs = b.find_lea_refs(va)
    print(f"目标 VA 0x{va:x}，lea 引用 {len(refs)} 处")
    sites = refs or [va]
    for r in sites[:4]:
        start = b.find_func_start(r)
        print(f"\n引用点 0x{r:x}  函数起点 ~ {hex(start) if start else '未定位'}")
        if not start:
            continue
        ins = list(b.disasm(start + 2, args.insns))
        print(f"指令 {len(ins)} 条")
        for i in ins:
            print("  " + b.fmt(i))
    return 0


def cmd_callers(args) -> int:
    b = Bin(args.target)
    for site in b.find_callees(args.va, limit=args.limit):
        print(f"0x{site:08x}")
    return 0


def cmd_magic(args) -> int:
    b = Bin(args.pe)
    pat = bytes.fromhex(args.hexbytes.replace(" ", ""))
    off = b.data.find(pat)
    n = 0
    while off >= 0 and n < args.limit:
        print(f"0x{off:08x}  VA 0x{b.ofs2va(off) or 0:x}")
        n += 1
        off = b.data.find(pat, off + 1)
    print(f"-- 命中 {n} 处")
    return 0


def main(argv: Optional[list] = None) -> int:
    ap = argparse.ArgumentParser(description="PE 符号辅助定位工具（x64）")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_find = sub.add_parser("find", help="搜索含指定子串的字符串")
    p_find.add_argument("pe")
    p_find.add_argument("substr")
    p_find.add_argument("--limit", type=int, default=40)
    p_find.set_defaults(func=cmd_find)

    p_func = sub.add_parser("func", help="由字符串/地址定位函数并反汇编")
    p_func.add_argument("pe")
    p_func.add_argument("target", help="字符串文件偏移或函数 VA（0x 前缀）")
    p_func.add_argument("--insns", type=int, default=120)
    p_func.set_defaults(func=cmd_func)

    p_call = sub.add_parser("callers", help="查找函数的直接调用点")
    p_call.add_argument("target", help="PE 路径")
    p_call.add_argument("va", type=lambda s: int(s, 16), help="函数 VA")
    p_call.add_argument("--limit", type=int, default=40)
    p_call.set_defaults(func=cmd_callers)

    p_magic = sub.add_parser("magic", help="按字节序列搜索（十六进制）")
    p_magic.add_argument("pe")
    p_magic.add_argument("hexbytes")
    p_magic.add_argument("--limit", type=int, default=20)
    p_magic.set_defaults(func=cmd_magic)

    args = ap.parse_args(list(argv) if argv is not None else None)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
