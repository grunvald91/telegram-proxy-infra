#!/usr/bin/env python3
"""DynamicUser runtime; never overwrite an existing persistent access map."""
import json,os,re,sys,tomllib,stat
from pathlib import Path
from replacement_telemt_runtime import validate_persistent_config,require

def prepare(cred,state):
    seed=(cred/"seed.toml").read_bytes()
    release=json.loads((cred/"release.json").read_bytes())
    auth=tomllib.loads(seed.decode())["server"]["api"]["auth_header"]
    require(isinstance(auth,str) and re.fullmatch(r"Bearer [a-f0-9]{64}",auth),"Invalid private auth")
    token=auth.split()[1];domain=release["tlsDomain"]
    d=validate_persistent_config(seed,domain,token)
    require(set(d["access"]["users"])=={"smoke_disabled"},"Unexpected seed identity")
    st=state.stat()
    require(stat.S_ISDIR(st.st_mode) and st.st_uid==os.geteuid() and not st.st_mode&0o077,"Unsafe dynamic state")
    config=state/"config.toml"
    try:
        fd=os.open(config,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,"wb") as f:f.write(seed);f.flush();os.fsync(f.fileno())
    except FileExistsError:
        pass
    fd=os.open(config,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        st=os.fstat(fd);require(stat.S_ISREG(st.st_mode) and st.st_uid==os.geteuid() and not st.st_mode&0o077 and 1<=st.st_size<=2000000,"Unsafe persistent config")
        with os.fdopen(fd,"rb",closefd=False) as f:raw=f.read(2000001)
        require(len(raw)==st.st_size,"Config changed during validation")
        validate_persistent_config(raw,domain,token)
    finally:os.close(fd)
    return config
def main():
    try:
        require(len(sys.argv)==2 and Path(sys.argv[1]).is_absolute(),"Invalid private binary path")
        cred=Path(os.environ["CREDENTIALS_DIRECTORY"]);state=Path(os.environ["STATE_DIRECTORY"])
        config=prepare(cred,state);os.execv(sys.argv[1],[sys.argv[1],str(config)])
    except Exception:return 2
if __name__=="__main__":raise SystemExit(main())
