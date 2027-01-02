#!/usr/bin/env python3
"""Aggregate only packet headers for a single approved synthetic RU/FI diagnostic.
No pcap or packet lines are written, no customer traffic is selected.
"""
import argparse,ipaddress,json,os,re,selectors,shutil,stat,subprocess,time,signal
from pathlib import Path
RU="62.173.154.194"
FI="217.11.167.91"
PORT="51821"
FILTER=f"ip and udp and ((src host {RU} and dst host {FI} and dst port {PORT}) or (src host {FI} and src port {PORT} and dst host {RU}))"
ROW=re.compile(r"\bIP (\d+\.\d+\.\d+\.\d+)\.(\d+) > (\d+\.\d+\.\d+\.\d+)\.(\d+):")
def direction(line):
 m=ROW.search(line)
 if not m:return None
 a,ap,b,bp=m.groups()
 if a==RU and b==FI and bp==PORT:return "inbound"
 if a==FI and ap==PORT and b==RU:return "outbound"
 return None
def emit(path,obj):
 tmp=path.with_suffix(".tmp")
 with tmp.open("x") as f:json.dump(obj,f);f.write("\n")
 os.replace(tmp,path)
def run(root):
 os.umask(0o077)
 assert os.geteuid()==0 and root.is_dir() and not root.is_symlink() and root.stat().st_uid==0 and stat.S_IMODE(root.stat().st_mode)==0o700
 assert re.fullmatch(r"/run/ru62-fi-observe-[a-f0-9-]{36}",str(root))
 assert not (root/"ready.json").exists() and not (root/"summary.json").exists()
 tcp=shutil.which("tcpdump")
 assert tcp in ("/usr/bin/tcpdump","/usr/sbin/tcpdump"),"tcpdump unavailable"
 route=json.loads(subprocess.check_output(["ip","-j","-4","route","get",RU],text=True))
 assert len(route)==1 and route[0].get("prefsrc",route[0].get("src"))==FI
 dev=route[0]["dev"]; assert re.fullmatch(r"[A-Za-z0-9_.:-]{1,15}",dev)
 link=json.loads(subprocess.check_output(["ip","-j","link","show","dev",dev],text=True))
 assert len(link)==1 and link[0]["link_type"]=="ether","snaplen42 requires Ethernet"
 proc=subprocess.Popen([tcp,"-i",dev,"-n","-q","-l","-tt","-s","42",FILTER],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
 # Both streams stay in memory; never echo packet lines or stderr.
 sel=selectors.DefaultSelector()
 for pipe in (proc.stdout,proc.stderr):sel.register(pipe,selectors.EVENT_READ)
 start=time.monotonic(); ready=False; counts={"inbound":0,"outbound":0,"unparsed":0}
 buffers={proc.stdout:b"",proc.stderr:b""}
 dropped=None
 def consume(pipe,row):
  nonlocal ready,dropped
  if pipe==proc.stderr:
   if b"listening on " in row and not ready:
    ready=True;emit(root/"ready.json",{"ready":True,"snaplen":42,"duration_seconds":115})
   match=re.search(rb"^(\d+) packets dropped by kernel",row)
   if match:dropped=int(match.group(1))
   return
  d=direction(row.decode("ascii",errors="replace"))
  counts[d if d else "unparsed"]+=1
 try:
  while time.monotonic()-start<115:
   if not ready and time.monotonic()-start>8:raise RuntimeError("capture not ready")
   if proc.poll() is not None:raise RuntimeError("capture ended early")
   for event,_ in sel.select(.25):
    p=event.fileobj;raw=os.read(p.fileno(),4096)
    if not raw:sel.unregister(p);continue
    parts=(buffers[p]+raw).split(b"\n");buffers[p]=parts.pop()
    for row in parts:consume(p,row)
 finally:
  if proc.poll() is None:proc.send_signal(signal.SIGINT)
  sel.close()
  try:out,err=proc.communicate(timeout=5)
  except subprocess.TimeoutExpired:
   proc.kill();out,err=proc.communicate()
  for pipe,raw in ((proc.stdout,out),(proc.stderr,err)):
   for row in (buffers[pipe]+raw).splitlines():consume(pipe,row)
  emit(root/"summary.json",{"ready":ready,"complete":ready and time.monotonic()-start>=114 and proc.returncode==0 and dropped==0 and counts["unparsed"]==0,"duration_seconds":round(time.monotonic()-start),"dropped":dropped,**counts})
if __name__=="__main__":
 p=argparse.ArgumentParser();p.add_argument("--state",type=Path,required=True);run(p.parse_args().state)
