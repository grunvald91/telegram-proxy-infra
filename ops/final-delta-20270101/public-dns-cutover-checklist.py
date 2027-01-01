#!/usr/bin/env python3
"""Read-only authoritative exact A/AAAA/CNAME inventory. No DNS mutations."""
import concurrent.futures as cf,json,re,subprocess
ZONES={
"servgo.ru":["servgo.ru","www.servgo.ru","*.servgo.ru","migration-probe-20270101f73a.servgo.ru","mail.servgo.ru","growth.servgo.ru","promo.servgo.ru","gid.servgo.ru","sto.servgo.ru","smena.servgo.ru","tech.servgo.ru","cdn.servgo.ru","tg.servgo.ru","relay.servgo.ru"],
"eunoia.fun":["eunoia.fun","www.eunoia.fun","*.eunoia.fun","migration-probe-20270101f73a.eunoia.fun","tg.eunoia.fun"],
"spokoino.site":["spokoino.site","www.spokoino.site","*.spokoino.site","migration-probe-20270101f73a.spokoino.site"],
"bandbook.site":["bandbook.site","www.bandbook.site","*.bandbook.site","flight-profile.bandbook.site"],
"grunvald.qzz.io":["grunvald.qzz.io"],
"mnebyvpn.site":["fi.mnebyvpn.site","dns.mnebyvpn.site"],
"elitles-sochi.ru":["redesign.elitles-sochi.ru","elitles-sochi.ru","www.elitles-sochi.ru"]}
def dig(args):
    try:
        p=subprocess.run(["dig","+time=4","+tries=2",*args],capture_output=True,text=True,timeout=12)
        return p.stdout if p.returncode==0 else ""
    except subprocess.SubprocessError:return ""
def ns(zone):
    out=dig([zone,"NS","+short"])
    return sorted(set(x.rstrip(".") for x in out.splitlines() if re.fullmatch(r"[a-zA-Z0-9_.-]+\.",x)))
def query(item):
    zone,host,server,typ=item
    s=dig(["@"+server,host,typ,"+recurse" if server in ("1.1.1.1","8.8.8.8","9.9.9.9") else "+norecurse","+noall","+comments","+answer","+authority"])
    st=re.search(r"status: ([A-Z]+)",s);flag=re.search(r"flags: ([^;]+);",s);aa=bool(flag and "aa" in flag.group(1).split())
    records=[];soa=[]
    for line in s.splitlines():
        if not line or line.startswith(";"):continue
        q=line.split()
        if len(q)>=5 and q[1].isdigit() and q[2]=="IN":
            if q[3] in ("A","AAAA","CNAME"):records.append({"owner":q[0].rstrip("."),"ttl":int(q[1]),"type":q[3],"value":q[4].rstrip(".")})
            elif q[3]=="SOA" and len(q)>=11 and q[-1].isdigit():soa.append({"owner":q[0].rstrip("."),"negative_ttl":min(int(q[1]),int(q[-1])),"serial":q[6]})
    return {"zone":zone,"host":host,"ns":server,"type":typ,"status":st.group(1) if st else "UNAVAILABLE","authoritative":aa,"records":records,"negative_soa":soa}
def main():
    servers={}
    for zone in ZONES:
        q=ns(zone);actual=zone
        if not q and zone=="grunvald.qzz.io":actual="qzz.io";q=ns(actual)
        servers[zone]={"authority_zone":actual,"ns":q}
    print("DNS_NAMESERVERS "+json.dumps(servers,sort_keys=True))
    items=[(zone,host,server,typ) for zone,hosts in ZONES.items() for host in hosts for server in servers[zone]["ns"] for typ in ("A","AAAA","CNAME")]
    with cf.ThreadPoolExecutor(max_workers=12) as pool:
        results=list(pool.map(query,items))
    for zone,hosts in ZONES.items():
        for host in hosts:
            selected=[r for r in results if r["zone"]==zone and r["host"]==host]
            normalized={}
            for r in selected:
                key=r["type"]
                value={k:r[k] for k in ("status","authoritative","records","negative_soa")}
                canonical=json.dumps(value,sort_keys=True)
                normalized.setdefault(key,{}).setdefault(canonical,[]).append(r["ns"])
            out={typ:[{"ns":nss,**json.loads(k)} for k,nss in variants.items()] for typ,variants in normalized.items()}
            print("DNS_RECORD "+json.dumps({"host":host,"answers":out},sort_keys=True))
    cache_hosts=["servgo.ru","www.servgo.ru","mail.servgo.ru","growth.servgo.ru","eunoia.fun","www.eunoia.fun","spokoino.site","www.spokoino.site","flight-profile.bandbook.site","bandbook.site","cdn.servgo.ru","relay.servgo.ru","fi.mnebyvpn.site","dns.mnebyvpn.site","grunvald.qzz.io"]
    cache_items=[("recursive",host,server,"A") for host in cache_hosts for server in ("1.1.1.1","8.8.8.8","9.9.9.9")]
    with cf.ThreadPoolExecutor(max_workers=12) as pool:
        for result in pool.map(query,cache_items):print("DNS_RECURSIVE "+json.dumps(result,sort_keys=True))
if __name__=="__main__":main()
