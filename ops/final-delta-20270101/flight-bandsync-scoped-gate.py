#!/usr/bin/env python3
"""Guard for independent Flight/BandSongBook final delta only. Never stops units."""
import json, os, re, subprocess
from pathlib import Path

UNITS={
    "flight-bot.service":"/opt/flight_bot",
    "flight-passenger-web.service":"/opt/flight_bot",
    "bandsongbook-sync.service":"/opt/bandsongbook-sync",
}
PROPAGATE=("ConsistsOf","BoundBy","PropagatesStopTo","RequiredBy")
def query(name):
    args=["systemctl","show",name,"-p","Id","-p","LoadState","-p","ActiveState","-p","SubState","-p","MainPID","-p","WorkingDirectory"]
    for k in PROPAGATE: args.extend(["-p",k])
    p=subprocess.run(args,capture_output=True,text=True,check=True,timeout=10)
    return dict(line.split("=",1) for line in p.stdout.splitlines() if "=" in line)
def main():
    # Before any freeze, run --preflight separately to ensure no stop propagation.
    import sys
    if sys.argv[1:] not in (["--preflight"],["--assert-stopped"]):raise RuntimeError("explicit mode required")
    stopped=sys.argv[1]=="--assert-stopped"
    rows=[]
    for name,cwd in UNITS.items():
        d=query(name)
        if d.get("Id")!=name or d.get("LoadState")!="loaded" or d.get("WorkingDirectory")!=cwd:
            raise RuntimeError("unit identity mismatch")
        if any(x not in UNITS for k in PROPAGATE for x in d.get(k,"").split()):
            raise RuntimeError("stop propagation to unrelated unit")
        if stopped and (d.get("ActiveState")!="inactive" or d.get("MainPID")!="0"):
            raise RuntimeError("required writer not inactive")
        if not stopped and d.get("ActiveState") not in ("active","inactive"):
            raise RuntimeError("unit transition unknown; stop not authorized")
        rows.append({"unit":name,"state":d["ActiveState"],"pid":int(d["MainPID"])})
    if stopped:
        for p in Path("/proc").iterdir():
            if not p.name.isdigit():continue
            try:
                cwd=os.readlink(p/"cwd")
                if any(cwd==x or cwd.startswith(x+"/") for x in UNITS.values()):
                    raise RuntimeError("remaining relevant process")
            except (FileNotFoundError,PermissionError,ProcessLookupError,OSError):pass
        q="SELECT count(*) FROM pg_stat_activity WHERE datname='flight_bot' AND pid<>pg_backend_pid() AND backend_type='client backend'"
        pg=subprocess.run(["runuser","-u","postgres","--","psql","-X","-A","-t","-v","ON_ERROR_STOP=1","-d","flight_bot","-c",q],capture_output=True,text=True,check=True,timeout=15)
        if pg.stdout.strip()!="0":raise RuntimeError("remaining Flight PostgreSQL connections")
        targets={str(Path("/opt/bandsongbook-sync")/f) for f in ("sync.db","sync.db-wal","sync.db-shm")}
        for proc in Path("/proc").iterdir():
            if not proc.name.isdigit():continue
            try:
                for fd in (proc/"fd").iterdir():
                    try:
                        if os.readlink(fd) in targets:raise RuntimeError("BandSync SQLite still in use")
                    except (FileNotFoundError,ProcessLookupError,OSError):pass
            except (FileNotFoundError,ProcessLookupError,OSError):pass
    print(json.dumps({"mode":sys.argv[1],"exact_units":rows,"pass":True,"other_services_untouched":True},sort_keys=True))
if __name__=="__main__":
    try:main()
    except Exception:
        raise SystemExit("SCOPED_GATE_REJECTED")
