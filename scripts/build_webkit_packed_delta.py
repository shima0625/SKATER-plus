#!/usr/bin/env python3
"""Build a compact LZ11 patch by preserving unchanged stock token groups."""
from __future__ import annotations

import hashlib
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STOCK_PACKED = ROOT / "input/webkit.cro.lex"
STOCK_RAW = ROOT / "input/webkit.cro"
TARGET_RAW = ROOT / "build/search-redirect-release/webkit-experimental.cro"
RAW_DELTA = ROOT / "build/search-redirect-release/search-webkit.delta"
OUTPUT = ROOT / "build/search-redirect-release/webkit-packed-hybrid.cro.lex"
DELTA_OUTPUT = ROOT / "patcher/romfs/assets/search-webkit-packed.delta"
TARGET_SHA256 = "2646e2fe9ccfee0b7e3a529094022dbaee68b7edeb3341d04b94e195ba6c8d6e"
sys.path.insert(0, str(ROOT / "scripts"))
from build_runtime_assets import make_delta
from decompress_lz11 import decompress


def groups(packed: bytes) -> list[tuple[int, int, int, int]]:
    assert packed[0] == 0x11
    size = int.from_bytes(packed[1:4], "little")
    assert size
    pos = 4
    raw = 0
    result = []
    while raw < size:
        start_pos, start_raw = pos, raw
        flags = packed[pos]
        pos += 1
        for bit in range(7, -1, -1):
            if raw >= size:
                break
            if not (flags & (1 << bit)):
                pos += 1
                raw += 1
                continue
            first = packed[pos]
            mode = first >> 4
            if mode == 0:
                length = ((first & 15) << 4 | packed[pos + 1] >> 4) + 0x11
                pos += 3
            elif mode == 1:
                length = ((first & 15) << 12 | packed[pos + 1] << 4 | packed[pos + 2] >> 4) + 0x111
                pos += 4
            else:
                length = mode + 1
                pos += 2
            raw += length
        result.append((start_pos, pos, start_raw, raw))
    assert pos == len(packed) and raw == size
    return result


def copy_spans(delta: bytes) -> list[tuple[int, int, int]]:
    assert delta[:4] == b"SKD1"
    count = struct.unpack_from("<I", delta, 12)[0]
    spans = []
    pos = 80
    target = 0
    for _ in range(count):
        kind, size = struct.unpack_from("<BI", delta, pos)
        pos += 5
        if kind == 0:
            source = struct.unpack_from("<I", delta, pos)[0]
            pos += 4
            spans.append((source, source + size, target))
        else:
            assert kind == 1
            pos += size
        target += size
    assert pos == len(delta)
    return spans


def main() -> None:
    packed = STOCK_PACKED.read_bytes()
    source = STOCK_RAW.read_bytes()
    target = TARGET_RAW.read_bytes()
    assert hashlib.sha256(packed).hexdigest() == "4efac6d2bd27c5c7077f4e5818bd5abce17d006780b6adc46f0e3175641c210f"
    assert decompress(packed) == source
    assert hashlib.sha256(target).hexdigest() == TARGET_SHA256
    spans = copy_spans(RAW_DELTA.read_bytes())
    candidates = []
    for ps, pe, rs, re in groups(packed):
        for src_start, src_end, tgt_start in spans:
            if src_start <= rs and re <= src_end:
                t = tgt_start + rs - src_start
                if t >= 4096 and rs >= 4096 and target[t - 4096:t] == source[rs - 4096:rs]:
                    candidates.append((t, t + re - rs, ps, pe))
                break
    candidates.sort()
    out = bytearray((0x11, len(target) & 255, len(target) >> 8 & 255, len(target) >> 16 & 255))
    at = 0
    copied = 0
    for t, end, ps, pe in candidates:
        if t < at or (t - at) % 8 or end > len(target):
            continue
        if t > at:
            for i in range(at, t, 8):
                out.append(0)
                out.extend(target[i:i + 8])
        out.extend(packed[ps:pe])
        at = end
        copied += end - t
    for i in range(at, len(target), 8):
        out.append(0)
        out.extend(target[i:i + 8])
    output = bytes(out)
    assert decompress(output) == target
    delta = make_delta(packed, output)
    OUTPUT.write_bytes(output)
    DELTA_OUTPUT.write_bytes(delta)
    print(f"stock={len(packed)} packed_target={len(output)} packed_delta={len(delta)} copied_raw={copied}")
    print(f"packed_sha256={hashlib.sha256(output).hexdigest()}")


if __name__ == "__main__":
    main()
