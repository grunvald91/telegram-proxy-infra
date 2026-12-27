# Appended to the existing pinned read-only inventory module.
import fcntl
import time

def restore():
    unit="mnebyvpn-awg-delivery.service"
    def prop(name):
        return call("systemctl","show","-p",name,"--value",unit)
    def protected(path, private=False):
        if path.is_symlink() or not path.is_file():
            raise ValueError("untrusted file")
        st=path.stat()
        if st.st_uid!=0 or st.st_nlink!=1 or st.st_mode & (0o077 if private else 0o022):
            raise ValueError("untrusted file permissions")
        return path.read_bytes()
    if os.geteuid()!=0 or "188.120.254.223/" not in call("ip","-o","-4","addr","show"):
        raise ValueError("incorrect host")
    lock=Path("/run/lock/mnebyvpn-awg-subscription-cutover.lock")
    fd=os.open(lock,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    try:
        meta=os.fstat(fd)
        if meta.st_uid!=0 or not stat.S_ISREG(meta.st_mode) or meta.st_nlink!=1 or meta.st_mode&0o077:
            raise ValueError("bad lock")
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        release=Path("/opt/mnebyvpn-controller/awg-worker-releases")/ADVISORY
        base=Path("/etc/systemd/system")/unit
        drop=base.parent/(unit+".d")/"90-isolated-awg-worker.conf"
        boot=base.parent/"multi-user.target.wants"/unit
        if (prop("WorkingDirectory")!=str(release) or prop("LoadState")!="loaded"
            or prop("NeedDaemonReload")!="no" or prop("UnitFileState")!="enabled"
            or prop("DropInPaths").split()!=[str(drop)] or prop("FragmentPath")!=str(base)
            or not boot.is_symlink() or boot.resolve(strict=True)!=base):
            raise ValueError("unit identity")
        argv=re.findall(r"(?:^|[;{]\s*)argv\[\]=([^;]+)",prop("ExecStart"))
        expected="/opt/mnebyvpn-controller/current/bin/node --experimental-strip-types "+str(release/"apps/service/src/awg-controller-delivery-worker.ts")
        if len(argv)!=1 or argv[0].strip()!=expected:
            raise ValueError("wrong command")
        raw=protected(base)
        for required in (b"ConditionPathExists=/root/mnebyvpn-controller/approvals/awg-delivery.enable",
          b"EnvironmentFile=/root/mnebyvpn-controller/config/awg-delivery.env",
          b"ProtectSystem=strict",b"NoNewPrivileges=yes",b"IPAddressDeny=any",b"Restart=no"):
            if raw.count(required)!=1: raise ValueError("sandbox drift")
        dr=protected(drop)
        if dr.count(str(release).encode())!=2 or dr.count(b"WorkingDirectory=")!=1 or dr.count(b"ExecStart=")!=2:
            raise ValueError("drop-in drift")
        if protected(Path("/root/mnebyvpn-controller/approvals/awg-delivery.enable"),True)!=b"FI217_AWG_WORKER_OWNER_APPROVED_V1\n":
            raise ValueError("approval missing")
        if worker_source(release)!="APPROVED_20261216_ADVISORY" or not (release/"node_modules/pg/package.json").is_file() or (release/"node_modules").is_symlink():
            raise ValueError("source drift")
        public=keys(WEB); worker=keys(WORKER)
        seed=worker.get("AWG_INCY_SUBSCRIPTION_SEED","")
        if not re.fullmatch(r"[a-f0-9]{64}",seed) or seed=="0"*64 or not hmac.compare_digest(public.get("AWG_INCY_SUBSCRIPTION_SEED",""),seed):
            raise ValueError("identity mismatch")
        if worker.get("MNEBYVPN_ENV")!="production" or worker.get("MNEBYVPN_AWG_DELIVERY_WORKER")!="enabled":
            raise ValueError("worker approval inactive")
        if any(public.get(k)!="yes" for k in ("WEB_FI_AWG_IN_SUBSCRIPTION_ENABLED","WEB_FI_AWG_MATERIAL_ENABLED","WEB_FI_AWG_REGISTRATION_ENABLED","WEB_NETWORK_PROVISIONING_VERIFIED")):
            raise ValueError("web flags")
        initial=db_status()
        if initial["FI_CUSTOMER_RELEASE"]!="true" or initial["FI_POOL_PROOF"]!="FRESH":
            raise ValueError("fresh proof required")
        print("FI_WORKER_PREFLIGHT=VERIFIED",flush=True)
        state=prop("ActiveState")
        if state in ("inactive","failed"):
            call("systemctl","start",unit)
            print("FI_WORKER_START=REQUESTED",flush=True)
        elif state!="active":raise ValueError("unit transitioning")
        for attempt in range(19):
            time.sleep(8)
            if prop("ActiveState")!="active" or prop("SubState")!="running" or int(prop("MainPID"))<=1:
                print("FI_WORKER_STATE=NOT_RUNNING",flush=True)
                return 2
            gates=fi_subscription_readiness()
            for k,v in gates.items(): print("FI_WORKER_CHECK_"+k+"="+v,flush=True)
            count=int(gates["ACTIVE_LINKED_ENTITLEMENTS"])
            if count>0 and int(gates["LINKED_SIGNED_ACKS"])==count and int(gates["LINKED_ACK_POOL_VERIFIED"])==count:
                print("FI_WORKER_SYNC=ALL_ACTIVE_LINKS_READY",flush=True)
                return 0
        print("FI_WORKER_SYNC=INCOMPLETE",flush=True)
        return 3
    finally:
        os.close(fd)

try:
    sys.exit(restore())
except (OSError,ValueError,TypeError,subprocess.SubprocessError) as exc:
    allowed={"untrusted file","untrusted file permissions","incorrect host","bad lock","unit identity","wrong command","sandbox drift","drop-in drift","approval missing","source drift","identity mismatch","worker approval inactive","web flags","fresh proof required","unit transitioning"}
    print("FI_WORKER_BLOCKED="+(str(exc) if isinstance(exc,ValueError) and str(exc) in allowed else type(exc).__name__),flush=True)
    sys.exit(2)
