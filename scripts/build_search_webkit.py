#!/usr/bin/env python3
"""Rebuild the 3DS search redirect CRO from a user's extracted stock WebKit."""
from pathlib import Path
import hashlib
import os
import shutil
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
SOURCE_DIR = ROOT / "payload/search-redirect"
OUTPUT_DIR = ROOT / "build/search-redirect-release"
TOOL_BIN = ROOT.parent / "3ds-tlsfix-research/p384-offline/build/arm-toolchain/xpack-arm-none-eabi-gcc-15.2.1-1.1/bin"
STOCK = ROOT / "input/webkit.cro"
sys.path.insert(0, str(ROOT / "scripts"))
from expand_cro_text import transform, rewrite_hashes
from build_runtime_assets import make_delta


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def tool(name: str) -> str:
    found = shutil.which(name)
    if found:
        return found
    if os.environ.get("DEVKITARM"):
        path = Path(os.environ["DEVKITARM"]) / "bin" / name
        if path.is_file():
            return str(path)
    path = TOOL_BIN / (name + ".exe")
    assert path.is_file(), path
    return str(path)


def run(args: list[str]) -> None:
    subprocess.run(args, cwd=SOURCE_DIR, check=True)


def thumb_b_w(source: int, target: int) -> bytes:
    """Encode a Thumb-2 unconditional branch within the same CRO text."""
    offset = target - (source + 4)
    assert offset % 2 == 0 and -(1 << 24) <= offset < (1 << 24)
    bits = offset & ((1 << 25) - 1)
    s = (bits >> 24) & 1
    i1 = (bits >> 23) & 1
    i2 = (bits >> 22) & 1
    j1 = (~(i1 ^ s)) & 1
    j2 = (~(i2 ^ s)) & 1
    first = 0xF000 | (s << 10) | ((bits >> 12) & 0x3ff)
    second = 0x9000 | (j1 << 13) | (j2 << 11) | ((bits >> 1) & 0x7ff)
    return struct.pack("<HH", first, second)


def apply_delta(source: bytes, delta: bytes) -> bytes:
    assert delta[:4] == b"SKD1"
    source_n, target_n, count = struct.unpack_from("<III", delta, 4)
    assert source_n == len(source) and delta[16:48] == hashlib.sha256(source).digest()
    out = bytearray()
    pos = 80
    for _ in range(count):
        kind, size = struct.unpack_from("<BI", delta, pos)
        pos += 5
        if kind == 0:
            off = struct.unpack_from("<I", delta, pos)[0]
            pos += 4
            out += source[off:off + size]
        elif kind == 1:
            out += delta[pos:pos + size]
            pos += size
        else:
            raise ValueError("bad delta command")
    assert pos == len(delta) and len(out) == target_n
    assert hashlib.sha256(out).digest() == delta[48:80]
    return bytes(out)


def main() -> None:
    stock = STOCK.read_bytes()
    assert sha(stock) == "cb98274c5b0aac8c08b1303950b4a6fac548e4d577a720a270e1985b7f7fcc79"
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    obj = OUTPUT_DIR / "hook.o"
    entry = OUTPUT_DIR / "entry.o"
    elf = OUTPUT_DIR / "hook.elf"
    binary = OUTPUT_DIR / "hook.bin"
    run([tool("arm-none-eabi-gcc"), "-c", "-O2", "-mthumb", "-mcpu=mpcore",
         "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
         "-o", str(obj), str(SOURCE_DIR / "hook.c")])
    run([tool("arm-none-eabi-as"), "-mcpu=mpcore", "-mthumb", "-o", str(entry), str(SOURCE_DIR / "entry.S")])
    run([tool("arm-none-eabi-ld"), "-T", str(SOURCE_DIR / "hook.ld"), "-o", str(elf), str(entry), str(obj)])
    run([tool("arm-none-eabi-objcopy"), "-O", "binary", str(elf), str(binary)])
    symbols = subprocess.check_output([tool("arm-none-eabi-nm"), str(elf)], text=True)
    header_entry = int(next(line.split()[0] for line in symbols.splitlines()
                            if line.endswith(" hook_header_entry")), 16) & ~1
    hook = binary.read_bytes()
    script = (SOURCE_DIR / "compat-script.js").read_bytes()
    assert script in hook and len(hook) <= 0x4800
    target = bytearray(transform(stock, 0x4000, hook)[0])
    assert stock[0x93ec:0x93f0] == bytes.fromhex("10b50068")
    target[0x93ec:0x93f0] = thumb_b_w(0x93ec, header_entry)
    target[0x8E446C:0x8E446F] = bytes.fromhex("81f672")
    rewrite_hashes(target)
    target = bytes(target)
    (OUTPUT_DIR / "webkit-experimental.cro").write_bytes(target)

    crr = bytearray((ROOT / "input/static.crr").read_bytes())
    assert len(crr) == 0x1000
    target_oss = apply_delta((ROOT / "input/oss.cro").read_bytes(),
                             (ROOT / "patcher/romfs/assets/oss.delta").read_bytes())
    assert sha(target_oss) == "a20be5f10c4ee9f7786762b406c9e24006166f9061068f1ee9b5c0aadcfc2a9e"
    crr[0x360:0x380] = hashlib.sha256(target_oss[:0x80]).digest()
    crr[0x3A0:0x3C0] = hashlib.sha256(target[:0x80]).digest()
    (OUTPUT_DIR / "search-tlsfix.crr").write_bytes(crr)

    delta = make_delta(stock, target)
    assert apply_delta(stock, delta) == target
    (OUTPUT_DIR / "search-webkit.delta").write_bytes(delta)
    print("hook", len(hook), sha(hook))
    print("webkit", len(target), sha(target))
    print("delta", len(delta), sha(delta))
    print("crr", len(crr), sha(crr))


if __name__ == "__main__":
    main()
