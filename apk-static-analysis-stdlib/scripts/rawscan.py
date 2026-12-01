#!/usr/bin/env python3
"""Raw printable-string scanner across ALL zip entries of an APK/XAPK.
Catches literals in assets/, res/, resources.arsc, native libs that a DEX-only
extractor misses. Emits evidence as  <entry>:<hexoffset>:<line>.

Usage: python3 rawscan.py app.apk out.txt 'client_id' 'code_challenge' 'accounts\\.logi\\.com'
"""
import zipfile, re, sys

def printable_runs(buf, minlen=6):
    out=[]; start=None
    for i,b in enumerate(buf):
        if 32<=b<127 or b==9:
            if start is None: start=i
        else:
            if start is not None and i-start>=minlen:
                out.append((start, buf[start:i].decode('latin-1')))
            start=None
    if start is not None and len(buf)-start>=minlen:
        out.append((start, buf[start:].decode('latin-1')))
    return out

def main(apk, patterns, out_path, maxlen=400):
    rx=[re.compile(p, re.I) for p in patterns]
    z=zipfile.ZipFile(apk)
    seen=set()
    with open(out_path,'w',encoding='utf-8') as fh:
        for n in z.namelist():
            if n.endswith('/'): continue
            try: buf=z.read(n)
            except Exception: continue
            for off,s in printable_runs(buf,6):
                for r in rx:
                    if r.search(s):
                        if (n,off) in seen: break
                        seen.add((n,off))
                        line='%s:0x%x: %s'%(n,off,s[:maxlen])
                        fh.write(line+'\n'); print(line); break
    print('# total hits', len(seen), '->', out_path)

if __name__=='__main__':
    main(sys.argv[1], sys.argv[3:], sys.argv[2])
