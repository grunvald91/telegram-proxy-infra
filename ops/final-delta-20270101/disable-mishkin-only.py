import json,subprocess
unit="mishkin-krd-bot.service"
def run(*a):return subprocess.run(a,check=True,capture_output=True,text=True,timeout=30).stdout.strip()
ip=json.loads(run("/usr/sbin/ip","-j","-4","addr","show"))
assert "188.120.254.223" in {a.get("local") for i in ip for a in i.get("addr_info",[])}
assert run("/usr/bin/systemctl","show","-p","WorkingDirectory","--value",unit)=="/opt/mishkin-krd-bot"
assert run("/usr/bin/systemctl","show","-p","FragmentPath","--value",unit)=="/etc/systemd/system/mishkin-krd-bot.service"
# Owner explicitly ordered this named bot stopped and permanently disabled; preserve all data.
subprocess.run(["/usr/bin/systemctl","disable","--now",unit],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=45)
active=subprocess.run(["/usr/bin/systemctl","is-active",unit],capture_output=True,text=True,timeout=10).stdout.strip()
enabled=subprocess.run(["/usr/bin/systemctl","is-enabled",unit],capture_output=True,text=True,timeout=10).stdout.strip()
assert active=="inactive" and enabled=="disabled"
print(json.dumps({"source":"ru188","unit":unit,"active":active,"enabled":enabled,"data_deleted":False,"other_services_changed":False}))
