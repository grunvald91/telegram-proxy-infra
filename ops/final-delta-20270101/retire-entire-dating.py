import json,re,subprocess,time
def run(*a):return subprocess.run(a,check=True,capture_output=True,text=True,timeout=35).stdout.strip()
ip=json.loads(run("/usr/sbin/ip","-j","-4","addr","show"));assert "188.120.254.223" in {a.get("local") for i in ip for a in i.get("addr_info",[])}
unit="dating_bot.service"
assert run("/usr/bin/systemctl","show","-p","WorkingDirectory","--value",unit)=="/opt/dating_bot"
assert run("/usr/bin/systemctl","show","-p","FragmentPath","--value",unit)=="/etc/systemd/system/"+unit
# Owner explicitly retired the entire mixed dating service and its web listener.
subprocess.run(["/usr/bin/systemctl","disable","--now",unit],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=45)
time.sleep(60)
active=subprocess.run(["/usr/bin/systemctl","is-active",unit],capture_output=True,text=True,timeout=10).stdout.strip()
enabled=subprocess.run(["/usr/bin/systemctl","is-enabled",unit],capture_output=True,text=True,timeout=10).stdout.strip()
listeners=run("/usr/bin/ss","-ltnH").splitlines()
has_port=any(len(x.split())>=4 and x.split()[3].rsplit(":",1)[-1]=="8081" for x in listeners)
assert active=="inactive" and enabled=="disabled" and not has_port
print(json.dumps({"source":"ru188","unit":unit,"active":active,"enabled":enabled,"port8081_listening":has_port,"verified_after_seconds":60,"data_deleted":False,"other_services_changed":False}))
