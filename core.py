from __future__ import annotations
import json, hashlib, re

def obj(value, required, optional=()):
    if not isinstance(value,dict) or not required.issubset(value) or set(value)-set(required)-set(optional):
        raise ValueError("invalid object fields")

def label(value):
    if not isinstance(value,str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,119}",value):
        raise ValueError("invalid identifier")
    return value

def labels(value):
    if not isinstance(value,list) or len(value)>10000: raise ValueError("invalid identifiers")
    result=[label(x) for x in value]
    if len(set(result))!=len(result): raise ValueError("duplicate identifier")
    return sorted(result)

def integer(value, lo, hi):
    if type(value) is not int or not lo<=value<=hi: raise ValueError("integer out of range")
    return value

def digest(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode()).hexdigest()
import re
SECRET=re.compile(r'(?i)(password|api[_ -]?key|access[_ -]?token|secret)\s*[:=]|-----BEGIN .*PRIVATE KEY-----|sk-[A-Za-z0-9_-]{16,}')
def evaluate(d):
    obj(d,{'project','query','notes','limit'})
    project=label(d['project']); q=d['query']; limit=integer(d['limit'],1,20)
    if not isinstance(q,str) or not q.strip() or len(q)>150 or SECRET.search(q): raise ValueError("invalid query")
    if not isinstance(d['notes'],list) or len(d['notes'])>10000: raise ValueError("invalid notes")
    words=set(re.findall(r'\w+',q.casefold())); found=[]; seen=set()
    if not words: raise ValueError("query requires terms")
    for n in d['notes']:
        obj(n,{'id','project','text','verified'}); ident=label(n['id']); label(n['project'])
        if ident in seen: raise ValueError("duplicate id")
        seen.add(ident)
        if n['project']!=project: continue
        t=n['text']
        if not isinstance(t,str) or not t.strip() or len(t)>1800 or SECRET.search(t) or type(n['verified']) is not bool: raise ValueError("invalid or sensitive note")
        score=len(words&set(re.findall(r'\w+',t.casefold())))
        if score: found.append((score,n['verified'],ident,{'id':ident,'verified':n['verified'],'text':t[:600]}))
    found.sort(key=lambda v:(-v[0],-int(v[1]),v[2]))
    return {'results':[v[3] for v in found[:limit]],'project':project}
