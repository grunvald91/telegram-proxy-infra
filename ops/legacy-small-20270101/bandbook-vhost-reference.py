"""Exact BandBook vhost reference only; encrypted before transport, never interpreted or logged."""
import datetime as dt,hashlib,io,json,os,re,stat,subprocess,sys,tarfile
from pathlib import Path
HERE=Path(__file__).resolve().parent;SOURCE="188.120.254.223";FP="474f0a9f39ac67c3a51492ea715d0e25e86651260c5c75526d05e270646ae451"
ALLOWED={"/etc/nginx/sites-enabled/bandbook","/etc/nginx/sites-available/bandbook"}
def require(x): 
 if not x:raise RuntimeError("exact reference guard")
def main():
 os.umask(0o077);require(os.geteuid()==0)
 addrs={a.get("local") for i in json.loads(subprocess.run(["/usr/sbin/ip","-j","-4","addr","show"],capture_output=True,text=True,check=True).stdout) for a in i.get("addr_info",[])};require(SOURCE in addrs)
 gate=HERE/"BANDBOOK-VHOST-APPROVED.json";require(gate.is_file() and not gate.is_symlink() and gate.stat().st_size<4096)
 g=json.loads(gate.read_text());require(set(g)=={"schema_version","source","approved_at","operator_approved","source_path","expected_sha256","data_reference_only"} and g["schema_version"]==1 and g["source"]=="ru188" and g["operator_approved"] is True and g["data_reference_only"] is True and g["source_path"] in ALLOWED and re.fullmatch("[a-f0-9]{64}",g["expected_sha256"]))
 require(-30<=(dt.datetime.now(dt.timezone.utc)-dt.datetime.fromisoformat(g["approved_at"].replace("Z","+00:00"))).total_seconds()<=900)
 path=Path(g["source_path"]);resolved=path.resolve(strict=True);require(str(resolved) in ALLOWED and resolved.is_file() and not resolved.is_symlink())
 st=resolved.stat();require(stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_size<=128*1024 and not st.st_mode&0o022)
 content=resolved.read_bytes();digest=hashlib.sha256(content).hexdigest();require(digest==g["expected_sha256"] and len(content)==st.st_size)
 from cryptography.hazmat.primitives import serialization
 from mnebyvpn_seal import public_fp
 pub=HERE/"mnebyvpn-recovery-public.pem";require(public_fp(serialization.load_pem_public_key(pub.read_bytes()))==FP)
 base=Path("/var/backups/mnebyvpn-sealed");require(base.is_dir() and base.stat().st_uid==0 and not base.stat().st_mode&0o077)
 stamp=dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ");output=base/("ru188-legacy-small-"+stamp+".tar.gz.mnebak");require(not output.exists() and not output.is_symlink())
 name="rootfs/etc/nginx/sites-enabled/bandbook"
 manifest={"format":3,"source":"ru188","scope":"exact protected Nginx vhost data-only reference; never automatically activate or execute","entries":[{"name":name,"size":len(content),"sha256":digest}],"source_path":g["source_path"],"reference_sha256":digest}
 proc=subprocess.Popen([sys.executable,str(HERE/"mnebyvpn_seal.py"),"encrypt","--public-key",str(pub),"--output",str(output)],stdin=subprocess.PIPE,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
 try:
  with tarfile.open(fileobj=proc.stdin,mode="w|gz") as tar:
   info=tarfile.TarInfo(name);info.size=len(content);info.mode=0o600;tar.addfile(info,io.BytesIO(content))
   raw=json.dumps(manifest,sort_keys=True).encode();info=tarfile.TarInfo("MANIFEST.json");info.size=len(raw);info.mode=0o600;tar.addfile(info,io.BytesIO(raw))
  proc.stdin.close();require(proc.wait(timeout=60)==0);require(hashlib.sha256(resolved.read_bytes()).hexdigest()==digest)
 except BaseException:
  if proc.poll() is None:proc.kill();proc.wait()
  output.unlink(missing_ok=True);raise
 print(json.dumps({"backup_filename":output.name,"ciphertext_bytes":output.stat().st_size,"ciphertext_sha256":hashlib.sha256(output.read_bytes()).hexdigest(),"reference_sha256":digest,"reference_bytes":len(content),"ciphertext_only":True},sort_keys=True))
if __name__=="__main__":
 try:main()
 except Exception as e:print("BANDBOOK_REFERENCE_BLOCKED category="+type(e).__name__,file=sys.stderr);raise SystemExit(2)
