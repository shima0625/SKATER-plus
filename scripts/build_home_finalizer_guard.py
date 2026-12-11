#!/usr/bin/env python3
"""Build a JPN SKATER ARM finalizer guard in mapped text padding.

The finalizer enumerates callback entries through a pointer/count pair. On
hardware, a HOME hang had a null pointer and an invalid, huge count. Skip the
enumeration when its pointer is null, preserving the stock path otherwise.
"""
from pathlib import Path
import argparse
import hashlib
import struct

ROOT = Path(__file__).resolve().parents[1]
STOCK = ROOT / "input/JPN.code.bin"
SOURCE = ROOT / "payload/search-redirect/jpn-base.ips"
OUTPUT = ROOT / "patcher/romfs/assets/JPN/code.ips"
UA_STORAGE = 0x27DC00
UA_IOS7 = (b"Mozilla/5.0 (iPhone; CPU iPhone OS 7_0 like Mac OS X) "
           b"AppleWebKit/536.26 (KHTML, like Gecko) Version/7.0 "
           b"Mobile/11A465 Safari/8536.25\0")
UA_IOS7_LITE = UA_IOS7.replace(b"Version/7.0", b"Version/6.0")
UA_IOS6 = (b"Mozilla/5.0 (iPhone; CPU iPhone OS 6_0 like Mac OS X) "
           b"AppleWebKit/536.26 (KHTML, like Gecko) Version/6.0 "
           b"Mobile/10A403 Safari/8536.25\0")
VA_BASE = 0x100000
SITE_VA = 0x2788B4
HOOK_VA = 0x37DC90
SKIP_VA = 0x2788D8
RETURN_VA = 0x2788B8


def branch(src: int, dst: int, cond: int = 0xE) -> bytes:
    delta = dst - (src + 8)
    assert delta % 4 == 0 and -(1 << 25) <= delta < (1 << 25)
    return struct.pack("<I", (cond << 28) | 0x0A000000 | ((delta >> 2) & 0xFFFFFF))


def parse_ips(raw: bytes) -> list[tuple[int, bytes]]:
    assert raw.startswith(b"PATCH") and raw.endswith(b"EOF")
    out = []
    pos = 5
    while raw[pos:pos + 3] != b"EOF":
        off = int.from_bytes(raw[pos:pos + 3], "big")
        size = int.from_bytes(raw[pos + 3:pos + 5], "big")
        assert size and pos + 5 + size <= len(raw)
        out.append((off, raw[pos + 5:pos + 5 + size]))
        pos += 5 + size
    assert pos + 3 == len(raw)
    return out


def encode_ips(records: list[tuple[int, bytes]]) -> bytes:
    out = bytearray(b"PATCH")
    for off, data in sorted(records):
        assert 0 <= off < 1 << 24 and 0 < len(data) < 1 << 16
        out += off.to_bytes(3, "big") + len(data).to_bytes(2, "big") + data
    return bytes(out + b"EOF")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--ua", choices=("ios18", "ios7", "ios7lite", "ios6"), default="ios7lite")
    args = parser.parse_args()
    stock = STOCK.read_bytes()
    assert hashlib.sha256(stock).hexdigest().upper() == "8B06E7D18DF8D9DFFFF161D26D3213A2C474888C35491CF0C96C709931C8D914"
    site = SITE_VA - VA_BASE
    hook = HOOK_VA - VA_BASE
    assert stock[site:site + 4] == struct.pack("<I", 0xE5950004)  # ldr r0,[r5,#4]
    assert stock[hook:hook + 20] == bytes(20)
    assert 0x27DC00 + 137 < hook and hook + 20 <= 0x27E000
    # ldr r0,[r5]; cmp r0,#0; beq stock skip; ldr r0,[r5,#4]; b stock continuation
    code = (struct.pack("<II", 0xE5950000, 0xE3500000)
            + branch(HOOK_VA + 8, SKIP_VA, 0)
            + struct.pack("<I", 0xE5950004)
            + branch(HOOK_VA + 16, RETURN_VA))
    records = parse_ips(SOURCE.read_bytes())
    if args.ua in ("ios7", "ios7lite", "ios6"):
        storage = [(off, data) for off, data in records if off == UA_STORAGE]
        assert len(storage) == 1 and len(storage[0][1]) == 137
        assert len(UA_IOS7) <= len(storage[0][1])
        ua = {"ios7": UA_IOS7, "ios7lite": UA_IOS7_LITE, "ios6": UA_IOS6}[args.ua]
        records = [(off, (ua.ljust(len(storage[0][1]), b"\0") if off == UA_STORAGE else data))
                   for off, data in records]
    assert all(not (off < site + 4 and site < off + len(data)) for off, data in records)
    assert all(not (off < hook + len(code) and hook < off + len(data)) for off, data in records)
    records += [(site, branch(SITE_VA, HOOK_VA)), (hook, code)]
    patched = bytearray(stock)
    for off, data in records:
        patched[off:off + len(data)] = data
    assert patched[site:site + 4] == branch(SITE_VA, HOOK_VA)
    assert patched[hook:hook + len(code)] == code
    output = OUTPUT if args.ua == "ios7lite" else ROOT / f"build/search-redirect-release/home-finalizer-guard-{args.ua}-jpn.ips"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_bytes(encode_ips(records))
    print(output)
    print("bytes", output.stat().st_size, "sha256", hashlib.sha256(output.read_bytes()).hexdigest())


if __name__ == "__main__":
    main()
