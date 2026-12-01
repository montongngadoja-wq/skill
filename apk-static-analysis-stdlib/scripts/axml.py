#!/usr/bin/env python3
"""
axml.py - Self-contained Android binary XML (AXML) parser using ONLY python stdlib.
Handles: header (0x0003 RES_XML_TYPE), chunk StringPool (0x0001), ResourceMap (0x0180),
XML_START_ELEMENT (0x0102), XML_END_ELEMENT (0x0103), XML_START_NAMESPACE(0x0100),
XML_CDATA(0x0104), and attribute typed-values. Outputs a readable XML-ish tree with
byte offsets for evidence.

Usage: python3 axml.py AndroidManifest.axml > manifest.xml

CRITICAL PITFALL: attribute stride is `attributeSize` (usually 20), NOT the inner
Res_value size (8). Advancing by the inner size walks off into garbage.
"""
import struct, sys, json

RES_NULL=0x0000; RES_STRING_POOL=0x0001; RES_XML=0x0003
RES_XML_START_NAMESPACE=0x0100; RES_XML_END_NAMESPACE=0x0101
RES_XML_START_ELEMENT=0x0102; RES_XML_END_ELEMENT=0x0103
RES_XML_CDATA=0x0104; RES_XML_RESOURCE_MAP=0x0180

TYPE_NULL=0x00; TYPE_REFERENCE=0x01; TYPE_ATTRIBUTE=0x02; TYPE_STRING=0x03
TYPE_FLOAT=0x04; TYPE_DIMENSION=0x05; TYPE_FRACTION=0x06; TYPE_INT_DEC=0x10
TYPE_INT_HEX=0x11; TYPE_INT_BOOLEAN=0x12; TYPE_INT_COLOR_ARGB8=0x1c
TYPE_INT_COLOR_RGB8=0x1d; TYPE_INT_COLOR_ARGB4=0x1e; TYPE_INT_COLOR_RGB4=0x1f

# Known android attribute resource IDs (subset relevant to security review)
ATTR_NAMES = {
 0x01010000:'theme',0x01010001:'label',0x01010002:'icon',0x01010003:'name',
 0x01010004:'manageSpaceActivity',0x01010005:'allowClearUserData',0x01010006:'permission',
 0x01010007:'readPermission',0x01010008:'writePermission',0x01010009:'protectionLevel',
 0x0101000a:'permissionGroup',0x0101000b:'sharedUserId',0x0101000c:'hasCode',
 0x0101000d:'persistent',0x0101000e:'enabled',0x0101000f:'debuggable',
 0x01010010:'exported',0x01010011:'process',0x01010012:'taskAffinity',0x01010013:'multiprocess',
 0x01010014:'finishOnTaskLaunch',0x01010015:'clearTaskOnLaunch',0x01010016:'stateNotNeeded',
 0x01010017:'excludeFromRecents',0x01010018:'authorities',0x01010019:'syncable',
 0x0101001a:'initOrder',0x0101001b:'grantUriPermissions',0x0101001c:'priority',
 0x0101001d:'launchMode',0x0101001e:'screenOrientation',0x0101001f:'configChanges',
 0x01010020:'description',0x01010021:'targetPackage',0x01010022:'handleProfiling',
 0x01010023:'functionalTest',0x01010024:'value',0x01010025:'resource',
 0x01010026:'mimeType',0x01010027:'scheme',0x01010028:'host',0x01010029:'port',
 0x0101002a:'path',0x0101002b:'pathPrefix',0x0101002c:'pathPattern',
 0x0101002d:'action',0x0101002e:'data',0x0101002f:'targetClass',
 0x0101020c:'minSdkVersion',0x01010270:'targetSdkVersion',0x01010271:'maxSdkVersion',
 0x01010280:'allowBackup',0x0101028f:'versionName',0x0101021b:'versionCode',
 0x01010281:'glEsVersion',0x01010285:'installLocation',
 0x010103af:'networkSecurityConfig',0x01010339:'usesCleartextTraffic',
 0x0101048f:'appComponentFactory',0x01010572:'requestLegacyExternalStorage',
 0x01010513:'directBootAware',0x0101026c:'anyDensity',0x0101056b:'extractNativeLibs',
 0x01010521:'foregroundServiceType',0x010107aa:'dataExtractionRules',
 0x01010697:'enableOnBackInvokedCallback',0x0101055a:'hasFragileUserData',
 0x01010030:'targetActivity',0x01010031:'alwaysRetainTaskState',
 0x01010032:'allowTaskReparenting',0x01010204:'autoVerify',
}

def u8(b,o): return b[o]
def u16(b,o): return struct.unpack_from('<H', b, o)[0]
def u32(b,o): return struct.unpack_from('<I', b, o)[0]

class StringPool:
    def __init__(self, buf, off):
        self.off = off
        chunk_type = u16(buf,off); header_size=u16(buf,off+2); chunk_size=u32(buf,off+4)
        self.chunk_size = chunk_size
        string_count = u32(buf,off+8)
        style_count  = u32(buf,off+12)
        flags        = u32(buf,off+16)
        strings_start= u32(buf,off+20)
        styles_start = u32(buf,off+24)
        utf8 = (flags & (1<<8)) != 0
        self.utf8 = utf8
        offsets = [u32(buf, off+header_size+4*i) for i in range(string_count)]
        base = off + strings_start
        self.strings = []
        for o in offsets:
            p = base + o
            if utf8:
                n = buf[p]; p+=1
                if n & 0x80: n = ((n & 0x7f) << 8) | buf[p]; p+=1
                m = buf[p]; p+=1
                if m & 0x80: m = ((m & 0x7f) << 8) | buf[p]; p+=1
                raw = buf[p:p+m]
                try: s = raw.decode('utf-8','replace')
                except Exception: s = raw.decode('latin-1')
            else:
                n = u16(buf,p); p+=2
                if n & 0x8000: n = ((n & 0x7fff) << 16) | u16(buf,p); p+=2
                raw = buf[p:p+2*n]
                s = raw.decode('utf-16-le','replace')
            self.strings.append(s)
    def __getitem__(self, i):
        # 0xffffffff (and out of range) means "absent"
        if i is None or i < 0 or i >= len(self.strings): return None
        return self.strings[i]

class Parser:
    def __init__(self, buf):
        self.buf = buf
        self.pool = None
        self.ns = {}
        self.events = []

    def parse(self):
        buf=self.buf
        magic = u16(buf,0); hsz=u16(buf,2); total=u32(buf,4)
        if magic != RES_XML:
            raise ValueError("not AXML (magic=0x%04x)"%magic)
        off = hsz
        end = min(total, len(buf))
        while off + 8 <= end:
            ctype = u16(buf,off); chdr=u16(buf,off+2); csize=u32(buf,off+4)
            if csize < 8: break
            if ctype == RES_STRING_POOL and self.pool is None:
                self.pool = StringPool(buf, off)
            elif ctype == RES_XML_RESOURCE_MAP:
                pass
            elif ctype == RES_XML_START_NAMESPACE:
                pfx = self.pool[u32(buf,off+16)]; uri=self.pool[u32(buf,off+20)]
                if uri: self.ns[uri]=pfx
                self.events.append({'type':'start_ns','prefix':pfx,'uri':uri,'off':off})
            elif ctype == RES_XML_END_NAMESPACE:
                pass
            elif ctype == RES_XML_START_ELEMENT:
                self._start_element(off)
            elif ctype == RES_XML_END_ELEMENT:
                name = self.pool[u32(buf,off+20)]
                self.events.append({'type':'end','name':name,'off':off})
            elif ctype == RES_XML_CDATA:
                txt = self.pool[u32(buf,off+20)]
                self.events.append({'type':'cdata','text':txt,'off':off})
            off += csize
        return self.events

    def _start_element(self, off):
        buf=self.buf
        ns_i = u32(buf,off+16); name_i=u32(buf,off+20)
        attr_start = u16(buf,off+24); attr_size=u16(buf,off+26); attr_count=u16(buf,off+28)
        name = self.pool[name_i]; ns = self.pool[ns_i]
        attrs=[]
        aoff = off+16+attr_start
        stride = attr_size if attr_size >= 20 else 20   # <-- THE critical fix
        for i in range(attr_count):
            ansh = u32(buf,aoff); aname_i=u32(buf,aoff+4); araw_i=u32(buf,aoff+8)
            rv_size=u16(buf,aoff+12); res0=u8(buf,aoff+14); dtype=u8(buf,aoff+15); data=u32(buf,aoff+16)
            aname = self.pool[aname_i]
            araw  = self.pool[araw_i] if araw_i != 0xffffffff else None
            ansp  = self.pool[ansh] if ansh != 0xffffffff else None
            resolved = aname
            if resolved in (None,''):
                resolved = ATTR_NAMES.get(data, 'attr?0x%08x'%data)
            attrs.append({'ns':ansp,'name':resolved,'rawname':aname,
                          'raw':araw,'dtype':dtype,'data':data,'off':aoff})
            aoff += stride
        self.events.append({'type':'start','name':name,'ns':ns,'attrs':attrs,'off':off})

def dtype_str(dtype,data,raw,pool):
    if dtype==TYPE_NULL: return 'null'
    if dtype==TYPE_STRING: return repr(pool[data]) if raw is None else repr(raw)
    if dtype==TYPE_INT_BOOLEAN: return 'true' if data!=0 else 'false'
    if dtype==TYPE_INT_HEX: return '0x%08x'%data
    if dtype==TYPE_INT_DEC: return str(data)
    if dtype==TYPE_REFERENCE: return '@ref/0x%08x'%data
    if dtype==TYPE_ATTRIBUTE: return '?attr/0x%08x'%data
    if dtype==TYPE_FLOAT: return repr(struct.unpack('<f',struct.pack('<I',data))[0])
    return '%s(0x%08x)'%('type%d'%dtype,data)

def short_ns(u):
    if not u: return ''
    if 'schemas.android.com/apk/res/android' in u: return 'android'
    if 'schemas.android.com/apk/res-auto' in u: return 'app'
    if 'schemas.android.com/tools' in u: return 'tools'
    return u

def render(p):
    p.parse()
    out=[]; depth=0
    for ev in p.events:
        if ev['type']=='start':
            pfx = short_ns(ev.get('ns'))
            attrs=' '.join('%s%s=%s'%(
                ((short_ns(a.get('ns'))+':') if short_ns(a.get('ns')) else ''),
                a['name'],
                dtype_str(a['dtype'],a['data'],a['raw'],p.pool)) for a in ev['attrs'])
            pre='  '*depth
            out.append('%s<%s %s  [off=0x%x]'%(pre,(pfx+':' if pfx else '')+ev['name'],attrs,ev['off']))
            depth+=1
        elif ev['type']=='end':
            depth=max(0,depth-1)
            out.append('%s</%s>'%('  '*depth,ev['name']))
        elif ev['type']=='cdata':
            out.append('%s<![CDATA[%s]]>'%('  '*depth,ev['text']))
    return '\n'.join(out)

if __name__ == '__main__':
    path = sys.argv[1]
    with open(path,'rb') as f: buf=f.read()
    print(render(Parser(buf)))
