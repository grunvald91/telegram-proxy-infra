#!/usr/bin/env python3
"""One isolated RU62 direct FI AWG handshake diagnostic. No default routes, DNS or pool update."""
import argparse,base64,json,os,re,stat,subprocess,sys
from pathlib import Path
ROOT=Path("/run/mneby-ru62-direct-awg");BIN=Path("/root/migration-20270101/staging/ru62-direct-awg-bin-20270102");IFACE="awgru62test";TIMER="mneby-ru62-direct-awg-cleanup"
RU="62.173.154.194";FI="217.11.167.91";CLIENT="10.73.91.253";GATEWAY="10.73.91.1"
def require(v,msg):
 if not v:raise RuntimeError(msg)
def call(args,timeout=15,check=True,input=None,env=None):
 return subprocess.run(args,capture_output=True,text=True,check=check,timeout=timeout,input=input,env=env)
def key(v):
 require(isinstance(v,str) and re.fullmatch(r"[A-Za-z0-9+/]{43}=",v) and len(base64.b64decode(v,validate=True))==32,"invalid key")
 return v
def protected(p):
 st=p.lstat();require(stat.S_ISREG(st.st_mode) and st.st_uid==0 and not st.st_mode&0o077 and not p.is_symlink(),"unsafe protected file")
 return p.read_text()
def preflight():
 require(os.geteuid()==0 and ROOT.is_dir() and not ROOT.is_symlink() and ROOT.stat().st_uid==0 and not ROOT.stat().st_mode&0o077,"root-only stage required")
 addresses={a.get("local") for link in json.loads(call(["ip","-j","-4","addr","show"]).stdout) for a in link.get("addr_info",[])}
 require(RU in addresses,"wrong RU VPS")
 routes=json.loads(call(["ip","-j","-4","route","get",FI]).stdout)
 require(len(routes)==1 and routes[0].get("prefsrc",routes[0].get("src"))==RU and routes[0].get("dev") not in {"lo",IFACE,"awg0","wg0","tun0"},"no verified direct FI source route")
 require(not Path("/sys/class/net",IFACE).exists(),"existing test interface")
 require(not call(["ip","-4","route","show","exact",GATEWAY+"/32"]).stdout.strip(),"existing exact gateway route")
 require(call(["systemctl","is-active","--quiet",TIMER+".timer"],check=False).returncode!=0,"existing test timer")
 require(BIN.is_dir() and not BIN.is_symlink() and BIN.stat().st_uid==0 and stat.S_IMODE(BIN.stat().st_mode)==0o700,"root-only executable directory required")
 for n in ("awg","awg-quick","amneziawg-go"):
  p=BIN/n;require(p.is_file() and not p.is_symlink() and p.stat().st_uid==0 and not p.stat().st_mode&0o022 and os.access(p,os.X_OK),"verified staged AWG binaries required")
def prepare():
 preflight();private=key(call([str(BIN/"awg"),"genkey"]).stdout.strip())
 p=ROOT/"client.key";require(not p.exists() and not p.is_symlink(),"existing client key")
 with p.open("x") as f:f.write(private+"\n")
 p.chmod(0o600)
 public=key(call([str(BIN/"awg"),"pubkey"],input=private+"\n").stdout.strip())
 print(json.dumps({"source":RU,"peerPublicKey":public,"clientIpv4":CLIENT,"endpoint":FI+":51821"}))
def config(m,private):
 require(set(m)=={"nodeId","hostname","port","serverPublicKey","headerKey","clientIp"} and m["nodeId"]=="fi-test-01" and m["hostname"]=="fi.mnebyvpn.site" and m["port"]==51821 and m["clientIp"]==CLIENT,"wrong exact FI material")
 lines=["[Interface]","Address = "+CLIENT+"/32","PrivateKey = "+key(private),"ListenPort = 0","MTU = 1280","Table = off","Jc = 0","Jmin = 0","Jmax = 0","S1 = 16","S2 = 16","S3 = 16","S4 = 16","H1 = 1","H2 = 2","H3 = 3","H4 = 4","HeaderProtectionKey = "+key(m["headerKey"]),"RandomTrailers = on","DisableCookies = off","","[Peer]","PublicKey = "+key(m["serverPublicKey"]),"Endpoint = "+FI+":51821","AllowedIPs = "+GATEWAY+"/32","PersistentKeepalive = 10",""]
 return "\n".join(lines)
def cleanup():
 if Path("/sys/class/net",IFACE).exists():call(["ip","link","del","dev",IFACE],check=False)
 call(["systemctl","stop",TIMER+".timer"],check=False)
 for n in ("client.key","material.json",IFACE+".conf"):
  p=ROOT/n
  if p.is_file() and not p.is_symlink() and p.stat().st_uid==0:p.unlink()
def run():
 preflight();m=json.loads(protected(ROOT/"material.json"));private=protected(ROOT/"client.key").strip()
 p=ROOT/(IFACE+".conf")
 with p.open("x") as f:f.write(config(m,private))
 p.chmod(0o600)
 before=call(["ip","-4","route","show","default"]).stdout
 # Independent local TTL cleanup of the exact test interface if the SSH process dies.
 call(["systemd-run","--quiet","--collect","--unit="+TIMER,"--on-active=90s","/usr/sbin/ip","link","del","dev",IFACE])
 try:
  env={**os.environ,"PATH":str(BIN)+":/usr/sbin:/usr/bin:/sbin:/bin","WG_QUICK_USERSPACE_IMPLEMENTATION":str(BIN/"amneziawg-go")}
  call([str(BIN/"awg-quick"),"up",str(p)],timeout=25,env=env)
  require(call([str(BIN/"awg"),"show",IFACE,"endpoints"]).stdout.strip().split()[-1]==FI+":51821","wrong actual selected endpoint")
  call(["ip","route","add",GATEWAY+"/32","dev",IFACE])
  ping=call(["ping","-I",IFACE,"-n","-c","3","-W","4",GATEWAY],timeout=18,check=False)
  hs=call([str(BIN/"awg"),"show",IFACE,"latest-handshakes"]).stdout.strip().split()
  counters=call([str(BIN/"awg"),"show",IFACE,"transfer"]).stdout.strip().split()
  handshake=len(hs)==2 and hs[1].isdigit() and int(hs[1])>0
  rx=int(counters[1]) if len(counters)==3 and counters[1].isdigit() else 0
  tx=int(counters[2]) if len(counters)==3 and counters[2].isdigit() else 0
  require(call(["ip","-4","route","show","default"]).stdout==before,"default route drift")
  print(json.dumps({"source":RU,"endpoint":FI+":51821","actual_direct_handshake":handshake,"rx_bytes":rx,"tx_bytes":tx,"gateway_ping_ok":ping.returncode==0,"default_route_unchanged":True,"pool_attestation_written":False}))
 finally:cleanup()
 require(not Path("/sys/class/net",IFACE).exists() and call(["ip","-4","route","show","default"]).stdout==before,"local cleanup incomplete")
def main():
 p=argparse.ArgumentParser();p.add_argument("--mode",choices=("prepare","run","cleanup"),required=True);a=p.parse_args()
 {"prepare":prepare,"run":run,"cleanup":cleanup}[a.mode]()
if __name__=="__main__":
 try:main()
 except RuntimeError as e:print("RU62_DIRECT_AWG_BLOCKED="+str(e),file=sys.stderr);raise SystemExit(2)
 except Exception as e:print("RU62_DIRECT_AWG_BLOCKED="+type(e).__name__,file=sys.stderr);raise SystemExit(2)
