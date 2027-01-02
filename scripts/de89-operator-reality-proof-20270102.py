#!/usr/bin/env python3
"""Dedicated Germany operator Reality probe; real HTTPS and expected egress; no grants."""
import argparse, importlib.util, ipaddress, json, pathlib, re, sys, uuid
ROOT=pathlib.Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location("trusted_ws_xhttp",ROOT/"de89-operator-external-proof.py")
trusted=importlib.util.module_from_spec(spec);spec.loader.exec_module(trusted)
def make_config(meta,cred,port):
    assert meta["network"] in ("tcp","raw") and meta["flow"]=="xtls-rprx-vision"
    assert re.fullmatch(r"[A-Za-z0-9_-]{43}",meta["publicKey"])
    assert re.fullmatch(r"[0-9a-f]{16}",meta["shortId"])
    assert meta["serverName"]=="www.cloudflare.com"
    return {"log":{"loglevel":"none"},"inbounds":[{"listen":"127.0.0.1","port":port,
        "protocol":"socks","settings":{"auth":"noauth","udp":False}}],
        "outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"cdn.servgo.ru",
        "port":2053,"users":[{"id":str(uuid.UUID(cred)),"encryption":"none","flow":meta["flow"]}]}]},
        "streamSettings":{"network":meta["network"],"security":"reality","realitySettings":{
        "serverName":meta["serverName"],"fingerprint":"chrome","password":meta["publicKey"],
        "shortId":meta["shortId"],"spiderX":"/"}}}]}
def main():
    p=argparse.ArgumentParser();p.add_argument("--work",type=pathlib.Path);p.add_argument("--self-test",action="store_true");a=p.parse_args()
    if a.self_test:
        fixture={"network":"tcp","flow":"xtls-rprx-vision","publicKey":"a"*43,"shortId":"b"*16,"serverName":"www.cloudflare.com"}
        out=make_config(fixture,str(uuid.UUID(int=1)),19000)["outbounds"][0]
        assert out["settings"]["vnext"][0]["port"]==2053 and out["streamSettings"]["security"]=="reality"
        assert out["settings"]["vnext"][0]["address"]=="cdn.servgo.ru"
        print("DE89_REALITY_OFFLINE=PASS")
        return 0
    if not a.work:return 2
    try:
        meta=json.loads((a.work/"reality-operator.json").read_text())
        (a.work/"reality-operator.json").unlink()
        key=str(uuid.UUID(meta.pop("credential")))
        trusted.config=lambda mode,cred,port:make_config(meta,cred,port)
        result=trusted.check("reality",key,a.work)
        print("DE89_EXTERNAL_REALITY_OPERATOR_HTTPS_AND_EGRESS="+result,flush=True)
        return 0 if result=="pass" else 2
    except Exception:
        print("DE89_REALITY_PROBE=BLOCKED",flush=True)
        return 2
if __name__=="__main__":raise SystemExit(main())
