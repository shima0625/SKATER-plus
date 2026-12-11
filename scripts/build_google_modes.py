#!/usr/bin/env python3
"""Build the six pinned GoogleFix/redirect combinations from user-owned browser inputs."""
from pathlib import Path
import hashlib,json,shutil,sys
import build_search_webkit as rebuild
import build_webkit_packed_delta as packed
from expand_cro_text import rewrite_hashes
from build_runtime_assets import make_delta
ROOT=Path(__file__).resolve().parents[1]
def sha(b):return hashlib.sha256(b).hexdigest()
def main():
 source=ROOT/'payload/googlefix-modes';out=ROOT/'build/googlefix-modes';out.mkdir(parents=True,exist_ok=True)
 manifest=json.loads((source/'manifest.json').read_text())
 stock=(ROOT/'input/webkit.cro').read_bytes()
 for mode in manifest:
  folder=out/mode['name'];folder.mkdir(exist_ok=True)
  for n in ['entry.S','hook.c','hook.ld']:shutil.copy2(source/n,folder/n)
  shutil.copy2(source/mode['name']/'compat-script.js',folder/'compat-script.js')
  rebuild.SOURCE_DIR=folder;rebuild.OUTPUT_DIR=folder;rebuild.main()
  web=bytearray((folder/'webkit-experimental.cro').read_bytes());web[0x93ec:0x93f0]=stock[0x93ec:0x93f0];rewrite_hashes(web)
  assert sha(web)==mode['raw_sha']
  (folder/'webkit.cro').write_bytes(web);(folder/'webkit.delta').write_bytes(make_delta(stock,bytes(web)))
  packed.TARGET_RAW=folder/'webkit.cro';packed.RAW_DELTA=folder/'webkit.delta';packed.TARGET_SHA256=mode['raw_sha'];packed.OUTPUT=folder/'webkit.cro.lex';packed.DELTA_OUTPUT=ROOT/('patcher/romfs/assets/google-mode-'+str(mode['mode'])+'.delta');packed.main()
  assert sha(packed.OUTPUT.read_bytes())==mode['packed_sha']
  crr=bytearray((folder/'search-tlsfix.crr').read_bytes());crr[0x3a0:0x3c0]=hashlib.sha256(web[:0x80]).digest();assert sha(crr)==mode['crr_sha']
  (ROOT/('patcher/romfs/assets/google-mode-'+str(mode['mode'])+'.crr')).write_bytes(crr)
 # Store one stock-to-base delta, then small base-to-mode deltas.
 base=(out/manifest[0]['name']/'webkit.cro.lex').read_bytes()
 for mode in manifest[1:]:
  target=(out/mode['name']/'webkit.cro.lex').read_bytes()
  (ROOT/('patcher/romfs/assets/google-mode-'+str(mode['mode'])+'.delta')).write_bytes(make_delta(base,target))
 for name in ['search-webkit-packed.delta','search-tlsfix.crr']:
  stale=ROOT/'patcher/romfs/assets'/name
  if stale.exists():stale.unlink()
if __name__=='__main__':main()
