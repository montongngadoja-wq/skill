#!/usr/bin/env python3
"""Minimal Android resources.arsc parser (stdlib only).
Resolves resource IDs (0xPPTTEEEE) to their string value.
Handles: RES_TABLE 0x0002, RES_STRING_POOL 0x0001, RES_TABLE_PACKAGE 0x0200,
RES_TABLE_TYPE 0x0201 (incl. FLAG_SPARSE), RES_TABLE_TYPE_SPEC 0x0202.

Usage: python3 arsc.py app.apk 0x7f140000 [more ids...]

PITFALLS baked in:
 * type-ids repeat once per config -> merge, keep the variant with most non-empty entries
 * FLAG_SPARSE (flags bit 0x01) index = uint16 idx + uint16 offset (offset *4, 0xffff=absent)
"""
import struct, sys, zipfile

RES_STRING_POOL=0x0001; RES_TABLE=0x0002; RES_TABLE_PACKAGE=0x0200
RES_TABLE_TYPE=0x0201; RES_TABLE_TYPE_SPEC=0x0202
TYPE_STRING=0x03; TYPE_REFERENCE=0x01; TYPE_INT_DEC=0x10; TYPE_INT_BOOL=0x12; TYPE_INT_HEX=0x11

def u16(b,o): return struct.unpack_from('<H',b,o)[0]
def u32(b,o): return struct.unpack_from('<I',b,o)[0]

class SP:
    def __init__(self,b,off):
        hdr=u16(b,off+2); cnt=u32(b,off+8)
        flags=u32(b,off+16); sstart=u32(b,off+20)
        utf8=(flags & (1<<8))!=0
        base=off+sstart
        self.strings=[]
        for i in range(cnt):
            o=u32(b,off+hdr+4*i); p=base+o
            if utf8:
                n=b[p]; p+=1
                if n&0x80: n=((n&0x7f)<<8)|b[p]; p+=1
                m=b[p]; p+=1
                if m&0x80: m=((m&0x7f)<<8)|b[p]; p+=1
                self.strings.append(b[p:p+m].decode('utf-8','replace'))
            else:
                n=u16(b,p); p+=2
                if n&0x8000: n=((n&0x7fff)<<16)|u16(b,p); p+=2
                self.strings.append(b[p:p+2*n].decode('utf-16-le','replace'))
    def __getitem__(self,i):
        if i<0 or i>=len(self.strings): return None
        return self.strings[i]

def parse(source):
    b = source if isinstance(source,(bytes,bytearray)) else open(source,'rb').read()
    b=bytes(b)
    assert u16(b,0)==RES_TABLE, 'not arsc 0x%04x'%u16(b,0)
    hdrsz=u16(b,2); total=u32(b,4)
    res={'strings':None,'packages':[]}
    off=hdrsz; end=min(total,len(b)); gsp=None
    while off+8<=end:
        t=u16(b,off); csz=u32(b,off+4)
        if csz<8: break
        if t==RES_STRING_POOL and gsp is None:
            gsp=SP(b,off); res['strings']=gsp
        elif t==RES_TABLE_PACKAGE:
            res['packages'].append(parse_package(b,off,gsp,csz))
        off+=csz
    return res

def parse_package(b,off,gsp,chunk_size):
    hdrsz=u16(b,off+2)
    pid=u32(b,off+8)
    name=b[off+12:off+12+256].decode('utf-16-le','replace').split('\x00')[0]
    typeStringsOff=u32(b,off+268); keyStringsOff=u32(b,off+276)
    tpool=SP(b,off+typeStringsOff); kpool=SP(b,off+keyStringsOff)
    pkg={'id':pid,'name':name,'typeStrings':tpool.strings,'keyStrings':kpool.strings,'types':{}}
    p=off+hdrsz; endp=off+chunk_size
    while p+8<=endp:
        t=u16(b,p); csz=u32(b,p+4)
        if csz<8: break
        if t==RES_TABLE_TYPE:
            parse_type(b,p,pkg,tpool,kpool)
        p+=csz
    return pkg

def parse_type(b,off,pkg,tpool,kpool):
    hdrsz=u16(b,off+2); tid=b[off+8]; flags=b[off+9]
    entryCount=u32(b,off+12); entriesStart=u32(b,off+16)
    sparse = bool(flags & 0x01)   # FLAG_SPARSE
    entries=[None]*entryCount
    idx_off=off+hdrsz
    def get_entry(eo):
        eoff=off+entriesStart+eo
        esize=u16(b,eoff); ekey=u32(b,eoff+4)
        vstart=eoff+esize
        vtype=b[vstart+3]; vdata=u32(b,vstart+4)
        key = kpool[ekey] if ekey!=0xffffffff else None
        return {'key':key,'type':vtype,'data':vdata}
    if sparse:
        for i in range(entryCount):
            sidx=u16(b,idx_off+4*i); soff=u16(b,idx_off+4*i+2)
            if soff==0xffff: continue
            if sidx < entryCount: entries[sidx]=get_entry(soff*4)
    else:
        for i in range(entryCount):
            eo=u32(b,idx_off+4*i)
            if eo==0xffffffff: continue
            entries[i]=get_entry(eo)
    cand={'name':tpool[tid-1] if 0<=tid-1<len(tpool.strings) else '?','entries':entries,
          'entryCount':entryCount,'sparse':sparse}
    prev=pkg['types'].get(tid)
    if prev is None: pkg['types'][tid]=cand
    else:
        if sum(1 for e in prev['entries'] if e) >= sum(1 for e in entries if e):
            pkg['types'][tid]=prev   # keep richer variant
        else:
            cand['name']=prev['name']; pkg['types'][tid]=cand

def resolve(res, resid):
    pid=(resid>>24)&0xff; tid=(resid>>16)&0xff; eid=resid&0xffff
    for pkg in res['packages']:
        if pkg['id']!=pid: continue
        t=pkg['types'].get(tid)
        if not t or eid>=len(t['entries']): continue
        e=t['entries'][eid]
        if not e: continue
        if e['type']==TYPE_STRING and res['strings']:
            return res['strings'][e['data']], e
        return '(%s:0x%08x)'%({0x10:'int',0x12:'bool',0x11:'hex',0x01:'ref'}.get(e['type'],'t%d'%e['type']), e['data']), e
    return None,None

if __name__=='__main__':
    z=zipfile.ZipFile(sys.argv[1])
    res=parse(z.read('resources.arsc'))
    print('packages:', [(p['id'],p['name'],len(p['types'])) for p in res['packages']])
    for r in sys.argv[2:]:
        rid=int(r,16); v,e=resolve(res,rid)
        print('0x%08x -> %r   (key=%s)'%(rid, v, e['key'] if e else None))
