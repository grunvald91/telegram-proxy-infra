#!/usr/bin/env python3
"""Permanent OpenAI Sites family in the canonical shared DNS/SNI policy.

No expiry and no owner-specific grants. Render only; guarded release is separate.
"""
import json
import re
import sys
from pathlib import Path

ROOT = "chatgpt.site"
RULES = frozenset((ROOT, "*." + ROOT))
ORIGINS = ("104.18.22.186", "104.18.23.186")
TAG = "# MNEBYDNS_SHARED_CHATGPT_SITES"
DNS_PATTERN = r"(?i)^(?:[a-z0-9-]+[.])*(?:chatgpt[.]site)[.]$"
SNI_PATTERN = r"~*^(?:[a-z0-9-]+[.])*chatgpt[.]site$"
RR = ("A", "AAAA", "CNAME", "HTTPS", "SVCB")
RU = "188.120.254.223"
DE = "89.125.90.101"
FI = "217.11.167.91"

def add_personal(before):
    rules = json.loads(before)
    if not isinstance(rules, list) or not all(isinstance(r,str) for r in rules):
        raise ValueError("invalid existing policy")
    return (json.dumps(sorted(set(rules) | RULES), separators=(",",":"))+"\n").encode()

def nginx(before, origin):
    if origin not in ORIGINS:
        raise ValueError("origin not previously TLS-verified")
    if TAG in before or re.search(r"chatgpt(?:[.]|\\[.]|\[\.\])site",before,re.I):
        raise ValueError("existing Sites route; refuse override")
    anchor = r"(?m)^([ \t]*)map[ \t]+\$ssl_preread_server_name[ \t]+\$direct_mtproxy_backend[ \t]*\{[ \t]*$"
    matches=list(re.finditer(anchor,before))
    if len(matches)!=1:
        raise ValueError("missing/ambiguous public SNI map")
    m=matches[0]
    # Put the scoped regex at the end of the map (after hostnames, if present).
    end=re.search(r"(?m)^[ \t]*\}[ \t]*(?:#.*)?$",before[m.end():])
    if not end:
        raise ValueError("SNI map not closed")
    at=m.end()+end.start()
    block=m[1]+"    "+TAG+"\n"+m[1]+'    "'+SNI_PATTERN+'" '+origin+":443;\n"
    return before[:at]+block+before[at:]

def core_block(ingress, indent="    "):
    if ingress not in (RU,DE,FI):
        raise ValueError("unknown ingress")
    lines=[indent+TAG]
    for rr in RR:
        lines.extend((indent+"template IN "+rr+" . {",indent+"    match "+DNS_PATTERN))
        lines.append(indent+'    answer "{{ .Name }} 30 IN A '+ingress+'"' if rr=="A" else indent+"    rcode NOERROR")
        lines.extend((indent+"    fallthrough",indent+"}"))
    return "\n".join(lines)+"\n"

def render_core(before):
    # Existing shared DoT root blocks only. Infer each ingress from its
    # already deployed A answers. A dedicated Google-only zone stays intact.
    if TAG in before or re.search(r"chatgpt(?:[.]|\\[.]|\[\.\])site",before,re.I):
        raise ValueError("existing Sites DNS; refuse override")
    blocks=list(re.finditer(r"(?m)^([^\s#][^\n]*?)\{[ \t]*(?:#.*)?$",before))
    inserts=[]
    for i,m in enumerate(blocks):
        header=m[1].strip()
        if not any(re.fullmatch(r"(?:tls://|dns://)?\.(?::[0-9]+)?",z) for z in header.split()):
            continue
        stop=blocks[i+1].start() if i+1<len(blocks) else len(before)
        body=before[m.end():stop]
        answers=set(re.findall(r'(?m)^\s*answer\s+"{{ \.Name }} [0-9]+ IN A ([0-9.]+)"\s*$',body))
        if not answers: continue
        if len(answers)!=1 or not answers <= {RU,DE,FI}:
            raise ValueError("mixed or unexpected ingress in root zone")
        cache=list(re.finditer(r"(?m)^([ \t]+)cache[ \t]+30(?:[ \t]*\{|[ \t]*)[ \t]*$",body))
        if len(cache)!=1:
            raise ValueError("missing/ambiguous root-zone cache")
        inserts.append((m.end()+cache[0].start(),core_block(next(iter(answers)),cache[0][1])))
    if not inserts:
        raise ValueError("no canonical routed root block")
    out=before
    for pos,block in reversed(inserts):
        out=out[:pos]+block+out[pos:]
    return out,len(inserts)

def self_test():
    for name in ("chatgpt.site","a.chatgpt.site","a.b.chatgpt.site"):
        assert re.fullmatch(DNS_PATTERN,name+".")
        assert re.fullmatch(SNI_PATTERN[2:],name,re.I)
    for name in ("evilchatgpt.site","chatgpt.site.example.com","chatgpt.com","youtube.com"):
        assert not re.fullmatch(DNS_PATTERN,name+".")
        assert not re.fullmatch(SNI_PATTERN[2:],name,re.I)
    original=b'["chatgpt.com","*.googlevideo.com"]'
    out=add_personal(original)
    assert set(json.loads(out))==set(json.loads(original))|RULES
    assert add_personal(out)==out
    core='tls://.:853 {\n    template IN A gemini.google.com {\n        match ^gemini[.]google[.]com[.]$\n        answer "{{ .Name }} 30 IN A '+RU+'"\n    }\n    cache 30\n}\n'
    rendered,count=render_core(core)
    assert count==1 and rendered.replace(core_block(RU),"")==core
    n='stream {\n    map $ssl_preread_server_name $direct_mtproxy_backend {\n        hostnames;\n        default 127.0.0.1:9443;\n    }\n}\n'
    next_n=nginx(n,ORIGINS[0])
    assert next_n.count(TAG)==1 and "hostnames;" in next_n
    for fn,arg in ((render_core,rendered),(lambda x:nginx(x,ORIGINS[0]),next_n)):
        try:fn(arg)
        except ValueError:pass
        else:raise AssertionError("duplicate was accepted")
    print("SHARED_SITES_OFFLINE=PASS",flush=True)

if __name__=="__main__":
    if sys.argv[1:]==["--test"]:
        self_test()
    else:
        raise SystemExit(2)
