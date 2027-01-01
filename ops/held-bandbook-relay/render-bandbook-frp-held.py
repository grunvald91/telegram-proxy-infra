#!/usr/bin/env python3
"""Render held two-direction STCP configs ONLY, including dedicated signed node RPC. Doesn't install or start anything.
Inputs are fresh root-only credentials, never printed. No existing FRP reuse."""
import argparse,json,os,re,stat,pathlib,subprocess
from pathlib import Path
CONTROL=41908
SERVICES=("bandbook-ws-de","bandbook-decoy-planeta","mneby-node-rpc-de")
def req(x,m):
 if not x:raise RuntimeError(m)
def checked_dir(d):
 s=d.lstat();req(stat.S_ISDIR(s.st_mode) and not d.is_symlink() and s.st_uid==0 and not s.st_mode&0o077,"unsafe key directory")
def field(d,name):
 p=d/name;s=p.lstat();req(stat.S_ISREG(s.st_mode) and s.st_uid==0 and not s.st_mode&0o077 and not p.is_symlink(),"unsafe material")
 return str(p)
def make(d,side,phase,secret):
 req(side in {"de","planeta"} and phase in {"alt","final"},"wrong exact role")
 req(set(secret)=={"auth","ws","decoy","rpc"} and all(re.fullmatch(r"[a-f0-9]{64}",v) for v in secret.values()) and len(set(secret.values()))==4,"distinct 32-byte credentials required")
 addr="127.0.0.1" if side=="de" else "89.125.90.101"
 cert=field(d,"client.crt");key=field(d,"client.key");ca=field(d,"server-ca.crt")
 base=f'''serverAddr = "{addr}"
serverPort = {CONTROL}
user = "bandbook-relay"
loginFailExit = true
auth.method = "token"
auth.token = "{secret['auth']}"
auth.additionalScopes = ["HeartBeats", "NewWorkConns"]
transport.protocol = "tcp"
transport.tls.enable = true
transport.tls.trustedCaFile = "{ca}"
transport.tls.certFile = "{cert}"
transport.tls.keyFile = "{key}"
log.level = "error"
'''
 if side=="de":
  proxy,visitor=SERVICES[:2];pk,vk=secret["ws"],secret["decoy"];local=28797 if phase=="alt" else 18802;bind=28798 if phase=="alt" else 13002
 else:
  visitor,proxy=SERVICES[:2];pk,vk=secret["decoy"],secret["ws"];local=8798;bind=28796 if phase=="alt" else 18802
 config=base+f'''
[[proxies]]
name = "{proxy}"
type = "stcp"
secretKey = "{pk}"
localIP = "127.0.0.1"
localPort = {local}

[[visitors]]
name = "{visitor}-visitor"
type = "stcp"
serverName = "{visitor}"
secretKey = "{vk}"
bindAddr = "127.0.0.1"
bindPort = {bind}
'''
 if side=='de':
  config+=f'''\n[[proxies]]\nname = "mneby-node-rpc-de"\ntype = "stcp"\nsecretKey = "{secret['rpc']}"\nlocalIP = "127.0.0.1"\nlocalPort = {28799 if phase=='alt' else 28945}\n'''
 else:
  config+=f'''\n[[visitors]]\nname = "mneby-node-rpc-de-visitor"\ntype = "stcp"\nserverName = "mneby-node-rpc-de"\nsecretKey = "{secret['rpc']}"\nbindAddr = "127.0.0.1"\nbindPort = {28799 if phase=='alt' else 18944}\n'''
 return config
def server(d,secret):
 cert=field(d,"server.crt");key=field(d,"server.key");ca=field(d,"client-ca-bundle.crt")
 return f'''bindAddr = "0.0.0.0"
bindPort = {CONTROL}
proxyBindAddr = "127.0.0.1"
maxPortsPerClient = 3
allowPorts = [{{ single = 18802 }}, {{ single = 13002 }}, {{ single = 18944 }}]
detailedErrorsToClient = false
auth.method = "token"
auth.token = "{secret['auth']}"
auth.additionalScopes = ["HeartBeats", "NewWorkConns"]
transport.tls.force = true
transport.tls.certFile = "{cert}"
transport.tls.keyFile = "{key}"
transport.tls.trustedCaFile = "{ca}"
log.level = "error"
'''
GUARD='''table inet bandbook_frp_held {
  chain input {
    type filter hook input priority -20; policy accept;
    iifname "eth0" ip saddr 62.173.154.194 tcp dport 41908 accept
    iifname "lo" ip saddr 127.0.0.1 tcp dport 41908 accept
    tcp dport 41908 drop
  }
}
'''
def main():
 p=argparse.ArgumentParser();p.add_argument("directory",type=Path);p.add_argument("--side",required=True,choices=["de","planeta"]);p.add_argument("--render",action="store_true");a=p.parse_args()
 d=a.directory.resolve();req(a.directory==d,"absolute path without links required")
 checked_dir(d);req(not any(d.glob("ACTIVATE_*")),"already active")
 s=json.loads(Path(field(d,"secrets.json")).read_text())
 outputs={f"client-{phase}.held.toml":make(d,a.side,phase,s) for phase in ("alt","final")}
 if a.side=="de":outputs.update({"server.held.toml":server(d,s),"guard.held.nft":GUARD})
 req(all(not (d/n).exists() for n in outputs),"refuse overwrite")
 if not a.render:print("BANDBOOK_FRP_HELD_RENDER_PREFLIGHT_PASS");return
 os.umask(0o077)
 for n,c in outputs.items():
  with (d/n).open("x") as f:f.write(c)
 print(json.dumps({"held_files":sorted(outputs),"side":a.side,"activation":False,"exact_three_scoped_services":True}))
if __name__=="__main__":
 try:main()
 except Exception as e:raise SystemExit("HELD_RENDER_BLOCKED:"+type(e).__name__)
