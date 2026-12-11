#!/usr/bin/env python3
"""Verify packaged modes with the patcher's actual host-built C engine."""
from pathlib import Path
import argparse,ctypes as C,hashlib,json,sys
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'scripts'))
from decompress_lz11 import decompress
parser=argparse.ArgumentParser();parser.add_argument('--assets',type=Path,default=ROOT/'patcher/romfs/assets');parser.add_argument('--lib',type=Path,required=True);args=parser.parse_args()
lib=C.CDLL(str(args.lib.resolve()));lib.delta_apply.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t,C.POINTER(C.c_void_p),C.POINTER(C.c_size_t)];libc=C.CDLL(None);libc.free.argtypes=[C.c_void_p]
def apply(source,patch):
 p=C.c_void_p();n=C.c_size_t();rc=lib.delta_apply(patch,len(patch),source,len(source),C.byref(p),C.byref(n));result=C.string_at(p,n.value) if p.value else b''
 if p.value:libc.free(p)
 return rc,result
sha=lambda b:hashlib.sha256(b).hexdigest()
stock=(ROOT/'input/webkit.cro.lex').read_bytes();rc,base=apply(stock,(args.assets/'google-mode-0.delta').read_bytes());assert rc==0
rows=json.loads((ROOT/'payload/googlefix-modes/manifest.json').read_text());crrs=[]
for mode in rows:
 i=mode['mode'];source=stock if i==0 else base;patch=(args.assets/('google-mode-'+str(i)+'.delta')).read_bytes();rc,target=apply(source,patch);assert rc==0 and sha(target)==mode['packed_sha'];raw=decompress(target);assert sha(raw)==mode['raw_sha']
 script=(ROOT/'payload/googlefix-modes'/mode['name']/'compat-script.js').read_bytes();assert script in raw
 crr=(args.assets/('google-mode-'+str(i)+'.crr')).read_bytes();assert sha(crr)==mode['crr_sha'];assert crr[0x3a0:0x3c0]==hashlib.sha256(raw[:0x80]).digest();crrs.append(crr)
 for src,pat in [(source[:-1],patch),(source,patch[:-1]),(source,patch[:-1]+bytes([patch[-1]^1]))]:assert apply(src,pat)[0]!=0
 print('PASS mode',i,mode['name'],'C delta, decompression, script, CRR and corrupt-input rejection')
for crr in crrs[1:]:assert crr[:0x3a0]==crrs[0][:0x3a0] and crr[0x3c0:]==crrs[0][0x3c0:]
print('PASS only WebKit identity differs across CRRs')
