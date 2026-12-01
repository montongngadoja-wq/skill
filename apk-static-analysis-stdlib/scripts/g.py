#!/usr/bin/env python3
"""Regex search over a dexstr.py TSV dump.
Usage: python3 g.py strings_circle.txt 'client_id|code_verifier|S256' [maxprint]
Prints  <dex>@<hexoff> idx=<n> : <string>
"""
import re, sys
pat = re.compile(sys.argv[2], re.I)
limit = int(sys.argv[3]) if len(sys.argv)>3 else 200
count=0
with open(sys.argv[1],encoding='utf-8',errors='replace') as f:
    for line in f:
        p=line.rstrip().split('\t',3)
        if len(p)<4: continue
        if pat.search(p[3]):
            print('%s@%s idx=%s : %s'%(p[0],p[1],p[2],p[3][:400]))
            count+=1
            if count>=limit: break
