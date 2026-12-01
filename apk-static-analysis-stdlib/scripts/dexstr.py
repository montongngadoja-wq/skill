#!/usr/bin/env python3
"""Stdlib DEX string extractor: reads string_ids properly (ULEB128 len + MUTF-8).
Usage: python3 dexstr.py app.apk strings_app.txt
Output TSV: <dex-entry>\t0x<file-offset>\t<string-idx>\t<string>
"""
import struct, sys, re, zipfile

def uleb128(b,o):
    r=0; sh=0
    while True:
        v=b[o]; o+=1
        r |= (v & 0x7f) << sh
        if not (v & 0x80): break
        sh += 7
        if sh>35: break
    return r,o

def dex_strings(buf):
    try:
        str_size = struct.unpack_from('<I',buf,0x38)[0]
        str_off  = struct.unpack_from('<I',buf,0x3C)[0]
    except Exception:
        return []
    base = str_off
    out=[]
    for i in range(str_size):
        try:
            off = struct.unpack_from('<I',buf,base+4*i)[0]
        except Exception:
            break
        p = off
        n, p = uleb128(buf, p)
        start=p; units=0
        while units < n and p < len(buf):
            c=buf[p]
            if c==0: break
            if c < 0x80: p+=1; units+=1
            elif (c & 0xe0)==0xc0: p+=2; units+=1
            elif (c & 0xf0)==0xe0: p+=3; units+=1
            elif (c & 0xf8)==0xf0: p+=4; units+=2
            else: p+=1; units+=1
        raw = buf[start:p]
        try: s = raw.decode('utf-8','replace')
        except Exception: s = raw.decode('latin-1')
        out.append((i,off,s))
    return out

def scan(apk_path):
    z=zipfile.ZipFile(apk_path)
    names=[n for n in z.namelist() if re.match(r'classes\d*\.dex$',n)]
    allstr=[]
    for n in names:
        for (i,off,s) in dex_strings(z.read(n)):
            allstr.append((n,i,off,s))
    return allstr

if __name__=='__main__':
    apk=sys.argv[1]; out=sys.argv[2] if len(sys.argv)>2 else 'strings.txt'
    allstr=scan(apk)
    with open(out,'w',encoding='utf-8') as f:
        for (n,i,off,s) in allstr:
            f.write('%s\t0x%x\t%d\t%s\n'%(n,off,i,s))
    print('total strings', len(allstr), '->', out)
