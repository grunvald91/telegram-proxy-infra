import json,re,subprocess
from pathlib import Path
def run(*a):return subprocess.run(a,check=True,capture_output=True,text=True,timeout=30).stdout.strip()
ip=json.loads(run("/usr/sbin/ip","-j","-4","addr","show"))
assert "188.120.254.223" in {a.get("local") for i in ip for a in i.get("addr_info",[])}
sockets=run("/usr/bin/ss","-ltnpH").splitlines()
rows=[]
for unit,wd,allowed in [("dating_bot.service","/opt/dating_bot",set()),("wb-ozon-avito-bot.service","/opt/wb-ozon-avito-bot",{18081})]:
 assert run("/usr/bin/systemctl","show","-p","WorkingDirectory","--value",unit)==wd
 assert run("/usr/bin/systemctl","show","-p","FragmentPath","--value",unit)=="/etc/systemd/system/"+unit
 ports=[]
 for line in sockets:
  cols=line.split()
  if len(cols)<5:continue
  try:port=int(cols[3].rsplit(":",1)[1])
  except Exception:continue
  for num in set(re.findall(r"pid=([0-9]+)",line)):
   try:
    if unit in (Path("/proc")/num/"cgroup").read_text():ports.append((cols[3],port))
   except Exception:pass
 # A public or unexpected web listener means this may be mixed; leave untouched.
 if any(port not in allowed or not addr.startswith(("127.0.0.1:","[::1]:")) for addr,port in ports):
  rows.append({"unit":unit,"held_mixed_listener":True,"ports":sorted(set(p for a,p in ports))});continue
 subprocess.run(["/usr/bin/systemctl","disable","--now",unit],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=45)
 active=subprocess.run(["/usr/bin/systemctl","is-active",unit],capture_output=True,text=True,timeout=10).stdout.strip()
 enabled=subprocess.run(["/usr/bin/systemctl","is-enabled",unit],capture_output=True,text=True,timeout=10).stdout.strip()
 assert active=="inactive" and enabled=="disabled"
 rows.append({"unit":unit,"active":active,"enabled":enabled,"data_deleted":False})
print(json.dumps({"source":"ru188","owner_selected_retirements":rows,"other_services_changed":False}))
