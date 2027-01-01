#!/usr/bin/env python3
"""Fresh held separate relay identities. Init emits PUBLIC material only.
Complete derives distinct auth/services and synthetic test signer, destroys
exchange private key, renders no-active configs. Never installs units/firewall."""
import argparse,base64,hashlib,hmac,json,os,pathlib,re,shutil,stat,subprocess
from pathlib import Path
DE=Path("/root/planeta-de-bandbook-relay-held-20270101")
PLANETA=Path("/root/migration-20270101/staging/mneby-replacement-review-20270101/controller-production-held/bandbook-relay-held-20270101")
FRPC_SHA="60c63c44c710ebd4bd19f2797e97d95ddc6d648db650549e56ab786a81fd7810"
def req(ok,msg):
 if not ok:raise RuntimeError(msg)
def run(a,stdin=None):return subprocess.check_output(a,input=stdin,stderr=subprocess.DEVNULL,timeout=60)
def write(p,b,mode=0o600):
 with p.open("xb") as f:f.write(b)
 p.chmod(mode)
def path(side):return DE if side=="de" else PLANETA
def init(side):
 d=path(side);req(os.geteuid()==0 and not d.exists(),"wrong owner or directory exists")
 os.umask(0o077);d.mkdir(mode=0o700,parents=True)
 run(["openssl","genpkey","-algorithm","X25519","-out",str(d/"exchange.key")])
 run(["openssl","pkey","-in",str(d/"exchange.key"),"-pubout","-out",str(d/"exchange.pub")])
 ca=d/"local-ca.crt";cak=d/"local-ca.key"
 run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","90","-subj","/CN=MNEBY separate relay "+side+" CA","-addext","basicConstraints=critical,CA:TRUE","-addext","keyUsage=critical,keyCertSign,cRLSign","-keyout",str(cak),"-out",str(ca)])
 names=[("client","clientAuth","")]
 if side=="de":names.append(("server","serverAuth","subjectAltName=IP:89.125.90.101,IP:127.0.0.1\n"))
 try:
  for name,eku,san in names:
   key=d/(name+".key");csr=d/(name+".csr");cert=d/(name+".crt");ext=d/(name+".ext")
   run(["openssl","req","-new","-newkey","rsa:2048","-nodes","-subj","/CN=MNEBY separate relay "+side+" "+name,"-keyout",str(key),"-out",str(csr)])
   write(ext,("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage="+eku+"\n"+san).encode())
   run(["openssl","x509","-req","-in",str(csr),"-CA",str(ca),"-CAkey",str(cak),"-CAcreateserial","-days","90","-sha256","-extfile",str(ext),"-out",str(cert)])
   run(["openssl","verify","-purpose","sslserver" if name=="server" else "sslclient","-CAfile",str(ca),str(cert)])
   csr.unlink();ext.unlink()
 finally:
  cak.unlink(missing_ok=True);(d/"local-ca.srl").unlink(missing_ok=True)
 for f in d.iterdir():f.chmod(0o600)
 print(json.dumps({"side":side,"public_exchange_b64":base64.b64encode((d/"exchange.pub").read_bytes()).decode(),"public_ca_b64":base64.b64encode(ca.read_bytes()).decode(),"held":True,"activation":False}),flush=True)
def complete(side,peer_pub,peer_ca,renderer):
 d=path(side);req(os.geteuid()==0 and d.is_dir() and not d.is_symlink() and d.stat().st_mode&0o077==0,"unsafe directory")
 req(not any(d.glob("ACTIVATE_*")) and (d/"exchange.key").is_file() and not (d/"secrets.json").exists(),"not fresh held identity")
 os.umask(0o077)
 for p in (peer_pub,peer_ca):req(p.is_file() and not p.is_symlink() and p.stat().st_size<16384,"bad peer public material")
 write(d/"peer-exchange.pub",peer_pub.read_bytes());write(d/"peer-ca.crt",peer_ca.read_bytes())
 shared=run(["openssl","pkeyutl","-derive","-inkey",str(d/"exchange.key"),"-peerkey",str(d/"peer-exchange.pub")])
 req(len(shared)==32 and any(shared),"invalid peer exchange")
 (d/"exchange.key").unlink()
 def derive(label):return hmac.new(shared,b"mneby-separate-relay-v1\0"+label.encode(),hashlib.sha256).hexdigest()
 secrets={k:derive(k) for k in ("auth","ws","decoy","rpc")}
 req(len(set(secrets.values()))==4,"domain separation")
 write(d/"secrets.json",json.dumps(secrets,sort_keys=True).encode())
 write(d/"synthetic-node-key",derive("fixture-rpc").encode()+b"\n")
 # Production signer is NOT this fixture key and is not copied.
 de_ca=d/"local-ca.crt" if side=="de" else d/"peer-ca.crt"
 write(d/"server-ca.crt",de_ca.read_bytes())
 if side=="de":write(d/"client-ca-bundle.crt",(d/"local-ca.crt").read_bytes()+(d/"peer-ca.crt").read_bytes())
 prior=Path("/root/planeta-de-frp-production-held-20270101") if side=="de" else Path("/root/migration-20270101/staging/mneby-replacement-review-20270101/controller-production-held/frp-production-held")
 for name in (("frpc","frps") if side=="de" else ("frpc",)):
  f=prior/name;req(f.is_file() and not f.is_symlink(),"no previous verified binary")
  if name=="frpc":req(hashlib.sha256(f.read_bytes()).hexdigest()==FRPC_SHA,"FRPC hash mismatch")
  req(run([str(f),"--version"]).strip()==b"0.73.0","wrong binary version")
  shutil.copyfile(f,d/name);(d/name).chmod(0o700)
 run(["python3",str(renderer),str(d),"--side",side,"--render"])
 for phase in ("alt","final"):run([str(d/"frpc"),"verify","-c",str(d/("client-"+phase+".held.toml"))])
 if side=="de":
  run([str(d/"frps"),"verify","-c",str(d/"server.held.toml")])
  run(["nft","-c","-f",str(d/"guard.held.nft")])
 req(not any(d.glob("ACTIVATE_*")),"unexpected activation")
 print(json.dumps({"side":side,"held_configs_verified":True,"fresh_mtls":True,"distinct_service_credentials":3,"synthetic_signer_separate":True,"exchange_private_destroyed":True,"activation":False}),flush=True)
def main():
 p=argparse.ArgumentParser();p.add_argument("--side",required=True,choices=["de","planeta"]);g=p.add_mutually_exclusive_group(required=True);g.add_argument("--init",action="store_true");g.add_argument("--complete",action="store_true");p.add_argument("--peer-pub",type=Path);p.add_argument("--peer-ca",type=Path);p.add_argument("--renderer",type=Path);a=p.parse_args()
 if a.init:init(a.side)
 else:complete(a.side,a.peer_pub,a.peer_ca,a.renderer)
if __name__=="__main__":
 try:main()
 except Exception as e:raise SystemExit("HELD_IDENTITY_PREP_BLOCKED:"+type(e).__name__)
