#!/usr/bin/env python3
"""Structured manifest analysis on top of axml.py -> JSON + human report.

Usage:  python3 analyze_manifest.py circle logue ueboom     # expects AndroidManifest_<m>.axml on disk
Prereq: copy axml.py next to this file (it imports Parser/short_ns/dtype_str).
Emits per-app: application flags, uses-permissions, every component with exported/permission,
and every intent-filter's scheme/host/path (with byte offset).
"""
import sys, json, re
from axml import Parser, short_ns, dtype_str

def nd(e): return e['name'].split(':')[-1]

def av(e, key):
    for a in e['attrs']:
        if a['name']==key: return a
    return None

def aval(e, key, pool):
    a = av(e,key)
    if a is None: return None
    return dtype_str(a['dtype'],a['data'],a['raw'],pool)

def analyze(path):
    buf=open(path,'rb').read()
    p=Parser(buf); p.parse(); pool=p.pool
    res={'file':path,'package':None,'components':[],'uses_permissions':[],
         'features':[],'application':{},'intent_filters':[],'activities_all':[],
         'providers':[],'services':[],'receivers':[],'queries':[],'meta_data':[]}
    stack=[]
    for e in p.events:
        if e['type']=='start':
            stack.append(e)
            parent = stack[-2] if len(stack)>=2 else None
            pn = nd(parent) if parent else ''
            cn = nd(e)
            if cn=='manifest':
                res['package']=aval(e,'package',pool)
                for k in ('versionCode','versionName','compileSdkVersion','targetSdkVersion','installLocation','sharedUserId'):
                    v=aval(e,k,pool)
                    if v is not None: res[k]=v
            if cn=='uses-permission':
                res['uses_permissions'].append(aval(e,'name',pool))
            if cn=='uses-feature':
                res['features'].append(aval(e,'name',pool))
            if cn=='application':
                for k in ('allowBackup','debuggable','usesCleartextTraffic','networkSecurityConfig',
                          'requestLegacyExternalStorage','name','label','sharedUserId',
                          'extractNativeLibs','dataExtractionRules','fullBackupContent','testOnly',
                          'appComponentFactory','allowClearUserData'):
                    v=aval(e,k,pool)
                    if v is not None: res['application'][k]=v
            if cn=='meta-data' and pn=='application':
                res['meta_data'].append({'name':aval(e,'name',pool),'value':aval(e,'value',pool),'off':e['off']})
            if cn in ('activity','activity-alias','service','receiver','provider'):
                comp={'type':cn,'name':aval(e,'name',pool),
                      'exported':aval(e,'exported',pool),
                      'permission':aval(e,'permission',pool),
                      'readPermission':aval(e,'readPermission',pool),
                      'writePermission':aval(e,'writePermission',pool),
                      'authorities':aval(e,'authorities',pool),
                      'grantUriPermissions':aval(e,'grantUriPermissions',pool),
                      'launchMode':aval(e,'launchMode',pool),
                      'taskAffinity':aval(e,'taskAffinity',pool),
                      'process':aval(e,'process',pool),
                      'targetActivity':aval(e,'targetActivity',pool),
                      'off':e['off'],'filters':[]}
                res['components'].append(comp)
                {'activity':res['activities_all'],'provider':res['providers'],
                 'service':res['services'],'receiver':res['receivers']}[cn].append(comp)
            if cn=='intent-filter':
                comp=None
                for anc in reversed(stack[:-1]):
                    if nd(anc) in ('activity','activity-alias','service','receiver','provider'):
                        comp=anc; break
                f={'off':e['off'],'priority':aval(e,'priority',pool),
                   'actions':[],'categories':[],'data':[],
                   'component':aval(comp,'name',pool) if comp else None,
                   'component_type':nd(comp) if comp else None}
                if comp is not None:
                    nm=aval(comp,'name',pool)
                    for c in res['components']:
                        if c['name']==nm and c['off']==comp['off']: c['filters'].append(f); break
                res['intent_filters'].append(f)
            if cn=='action':
                if res['intent_filters']: res['intent_filters'][-1]['actions'].append(aval(e,'name',pool))
            if cn=='category':
                if res['intent_filters']: res['intent_filters'][-1]['categories'].append(aval(e,'name',pool))
            if cn=='data':
                d={k:aval(e,k,pool) for k in ('scheme','host','port','path','pathPrefix','pathPattern',
                     'pathAdvancedPattern','mimeType','ssp','sspPrefix','sspPattern')}
                d['off']=e['off']
                d={k:v for k,v in d.items() if v is not None}
                if res['intent_filters']: res['intent_filters'][-1]['data'].append(d)
            if cn=='package' and pn=='queries':
                res['queries'].append(aval(e,'name',pool))
        elif e['type']=='end':
            if stack and nd(stack[-1])==e['name']:
                stack.pop()
            else:
                for i in range(len(stack)-1,-1,-1):
                    if nd(stack[i])==e['name']:
                        del stack[i:]; break
    return res, p

def effective_exported(c):
    """Android default: exported = true if the component declares an intent-filter, else false."""
    if c.get('exported') is not None:
        return c['exported'] == 'true'
    return bool(c.get('filters'))

if __name__=='__main__':
    for m in sys.argv[1:]:
        path='AndroidManifest_%s.axml'%m
        r,p=analyze(path)
        open('%s_manifest.json'%m,'w').write(json.dumps(r,indent=1))
        print('==== %s (%s) ===='%(m, r['package']))
        print(' application:', json.dumps(r['application']))
        print(' perms:', len(r['uses_permissions']))
        print(' total components:', len(r['components']))
        for c in r['components']:
            exp='exported=%s eff=%s'%(c['exported'], effective_exported(c))
            line=' [%s] %s  %s perm=%s'%(c['type'],c['name'],exp,c['permission'])
            if c['authorities']: line+=' authorities=%s grantUri=%s'%(c['authorities'],c['grantUriPermissions'])
            print(line)
            for f in c['filters']:
                print('     IF actions=%s cats=%s'%(','.join(f['actions']),','.join(f['categories'])))
                for d in f['data']:
                    print('        data:', {k:v for k,v in d.items() if k!='off'}, 'off=0x%x'%d['off'])
        print()
