#!/usr/bin/env python3
"""実機で確認した検索転送とHOME保護をパッチャーへ組み込む。"""
from pathlib import Path
import hashlib
import json
import re
import sys

import build_home_finalizer_guard as home
import build_search_webkit as rebuild
import build_webkit_packed_delta as packed
from expand_cro_text import rewrite_hashes
from build_runtime_assets import make_delta

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'build/search-redirect-release'
ASSETS = ROOT / 'patcher/romfs/assets'
EXPECTED_RAW = 'f326ebe0b8b76a93f3faa58f840c4a902546ba72e32dabc168dab267b36c0a3c'
EXPECTED_CODE = '4b0ae5bbf4c3d5d7e6869ddbc479bf1c950f3a594c8261efda910a1c4fe588d8'
EXPECTED_CRR = '62d624281e6ad28f9a66be66d195f1bd99c6170db6d737229ea93ca809888bef'

def sha(b): return hashlib.sha256(b).hexdigest()

def main():
    OUT.mkdir(parents=True, exist_ok=True)
    sys.argv = [__file__, '--ua', 'ios7lite']
    home.main()
    assert sha((ASSETS / 'JPN/code.ips').read_bytes()) == EXPECTED_CODE
    rebuild.SOURCE_DIR = ROOT / 'payload/search-redirect'
    rebuild.OUTPUT_DIR = OUT
    rebuild.main()
    stock = (ROOT / 'input/webkit.cro').read_bytes()
    web = bytearray((OUT / 'webkit-experimental.cro').read_bytes())
    web[0x93ec:0x93f0] = stock[0x93ec:0x93f0]
    rewrite_hashes(web)
    assert sha(web) == EXPECTED_RAW, '固定したビルドのWebKitと一致しません'
    (OUT / 'webkit.cro').write_bytes(web)
    raw_delta = make_delta(stock, bytes(web))
    (OUT / 'webkit.delta').write_bytes(raw_delta)
    crr = bytearray((OUT / 'search-tlsfix.crr').read_bytes())
    crr[0x3a0:0x3c0] = hashlib.sha256(web[:0x80]).digest()
    assert sha(crr) == EXPECTED_CRR
    (ASSETS / 'search-tlsfix.crr').write_bytes(crr)
    packed.TARGET_RAW = OUT / 'webkit.cro'
    packed.RAW_DELTA = OUT / 'webkit.delta'
    packed.TARGET_SHA256 = EXPECTED_RAW
    packed.OUTPUT = OUT / 'webkit.cro.lex'
    packed.DELTA_OUTPUT = ASSETS / 'search-webkit-packed.delta'
    packed.main()
    # 旧版と同じハッシュ検査を維持し、期待する生成物だけを更新する。
    main_path = ROOT / 'patcher/source/main.c'
    source = main_path.read_text(encoding='utf-8')
    hashes = {'google_target_webkit_packed_sha': sha(packed.OUTPUT.read_bytes()),
              'google_target_webkit_raw_sha': EXPECTED_RAW, 'google_crr_sha': EXPECTED_CRR}
    for name, digest in hashes.items():
        values = ','.join('0x'+digest[i:i+2] for i in range(0,64,2))
        source, count = re.subn(r'(static const u8 '+name+r'\[32\]=)\{[^}]+\}',
                                lambda m: m[1]+'{'+values+'}', source)
        assert count == 1
    source = source.replace('googlefix-webkit-packed.delta','search-webkit-packed.delta')
    source = source.replace('search-tlsfix.crr','search-tlsfix.crr')
    source = source.replace('GoogleFix ', 'Search ')
    main_path.write_text(source, encoding='utf-8', newline='\n')
    result = {'code_sha256':EXPECTED_CODE,'webkit_raw_sha256':EXPECTED_RAW,
              'webkit_packed_sha256':hashes['google_target_webkit_packed_sha'],
              'crr_sha256':EXPECTED_CRR,'delta_bytes':packed.DELTA_OUTPUT.stat().st_size}
    (OUT/'manifest.json').write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(result))

if __name__ == '__main__': main()
