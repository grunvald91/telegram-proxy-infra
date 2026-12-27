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
        if prop("ActiveState")!="active" or prop("SubState")!="running" or int(prop("MainPID"))<=1:
            raise ValueError("worker inactive")

        RENEW_SOURCE="import pg from '/opt/mnebyvpn-controller/awg-worker-releases/22b70a02dd38e1a7cb98ee0dd5b8e22a4354de11/node_modules/pg/lib/index.js';\nimport {trustedControllerKey} from '/opt/mnebyvpn-controller/awg-worker-releases/22b70a02dd38e1a7cb98ee0dd5b8e22a4354de11/apps/service/src/awg-controller-delivery-worker.ts';\nimport {stageAwgGrant,normalizeAwgBillingRevision} from '/opt/mnebyvpn-controller/awg-worker-releases/22b70a02dd38e1a7cb98ee0dd5b8e22a4354de11/packages/provisioning/src/awg-controller-grants.ts';\nconst {Pool}=pg;\nconst db=new Pool({connectionString:process.env.DATABASE_URL,max:1,connectionTimeoutMillis:3000});\ntry{\n if(process.env.MNEBYVPN_ENV!=='production'||process.env.MNEBYVPN_AWG_DELIVERY_WORKER!=='enabled'||!process.env.DATABASE_URL?.startsWith('postgresql://mnebyvpn_awg_delivery:'))throw Error('wrong worker role');\n const query=`SELECT e.id::text AS entitlement_id,e.revision AS billing_revision,a.node_id,a.peer_public_key,a.revision AS allocation_revision,a.state AS allocation_state,\n  CASE WHEN a.entitlement_id IS NULL THEN 'MISSING_ALLOC'\n  WHEN a.state <> 'applied' THEN 'NOT_APPLIED'\n  WHEN o.billing_revision IS DISTINCT FROM e.revision THEN 'BILLING_REVISION_MISMATCH'\n  WHEN a.expires_at <= clock_timestamp() THEN 'EXPIRED_LOCAL'\n  WHEN a.expires_at > e.expires_at+interval '1 second' THEN 'LOCAL_EXPIRY_TOO_LONG'\n  WHEN o.state IS DISTINCT FROM 'applied' OR o.command_sha256 IS DISTINCT FROM a.last_command_sha256 OR NOT COALESCE(o.node_receipt_sha256 ~ '^[a-f0-9]{64}$',false) THEN 'ACK_MISSING'\n  ELSE 'READY' END AS reason\n  FROM entitlements e\n  JOIN provisioning_state v ON v.entitlement_id=e.id AND v.adapter='vpn' AND v.applied_revision=e.revision AND v.last_observed_at IS NOT NULL\n  LEFT JOIN vpn_awg_peer_allocations a ON a.entitlement_id=e.id AND a.node_id='fi-test-01'\n  LEFT JOIN vpn_awg_command_outbox o ON o.node_id=a.node_id AND o.entitlement_id=a.entitlement_id AND o.revision=a.revision AND o.op='grant'\n  WHERE e.product='vpn' AND e.state='ACTIVE' AND e.expires_at>clock_timestamp()`;\n const rows=(await db.query(query)).rows;\n const counts={};for(const r of rows)counts[r.reason]=(counts[r.reason]??0)+1;\n for(const [reason,count] of Object.entries(counts))console.log('FI_RENEW_'+reason+'='+count);\n const missing=rows.filter(r=>r.reason!=='READY');\n if(missing.length===0){console.log('FI_RENEW_ALREADY_READY=true');process.exitCode=0;}\n else if(missing.length===1 && missing[0].allocation_state==='applied' && ['BILLING_REVISION_MISMATCH','EXPIRED_LOCAL','ACK_MISSING','LOCAL_EXPIRY_TOO_LONG'].includes(missing[0].reason)){\n   const r=missing[0];\n   const revision=normalizeAwgBillingRevision(r.billing_revision);\n   if(revision===null || r.node_id!=='fi-test-01'||!Number.isSafeInteger(r.allocation_revision))throw Error('invalid candidate');\n   const key=trustedControllerKey(process.env.AWG_CONTROLLER_SIGNING_KEY_FILE??'',process.env.AWG_CONTROLLER_PUBLIC_SHA256??'');\n   const result=await stageAwgGrant(db,{nodeId:r.node_id,entitlementId:r.entitlement_id,peerPublicKey:r.peer_public_key,expectedBillingRevision:revision,expectedAllocationRevision:r.allocation_revision,expectedAllocationState:'applied'},key,new Date());\n   if(!result.staged||result.published)throw Error('invalid stage result');\n   console.log('FI_RENEW_STAGED_EXACT_ONE=true');\n }else{console.log('FI_RENEW_BLOCKED_UNEXPECTED_STATE=true');process.exitCode=3;}\n}catch(e){console.log('FI_RENEW_BLOCKED='+e.constructor.name);process.exitCode=2;}\nfinally{await db.end();}\n"
        env={k:worker[k] for k in ("DATABASE_URL","MNEBYVPN_ENV","MNEBYVPN_AWG_DELIVERY_WORKER","AWG_CONTROLLER_SIGNING_KEY_FILE","AWG_CONTROLLER_PUBLIC_SHA256")}
        result=subprocess.run(["/opt/mnebyvpn-controller/current/bin/node","--experimental-strip-types","--input-type=module"],input=RENEW_SOURCE,text=True,capture_output=True,env=env,timeout=30)
        for line in result.stdout.splitlines():
            if re.fullmatch(r"FI_RENEW_[A-Z_]+=(?:[0-9]+|true|[A-Za-z]+Error|Error)",line):
                print(line,flush=True)
        if result.returncode!=0:
            print("FI_RENEW_EXIT="+str(result.returncode),flush=True)
            return result.returncode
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
    allowed={"untrusted file","untrusted file permissions","incorrect host","bad lock","unit identity","wrong command","sandbox drift","drop-in drift","approval missing","source drift","identity mismatch","worker approval inactive","web flags","fresh proof required","unit transitioning","worker inactive"}
    print("FI_WORKER_BLOCKED="+(str(exc) if isinstance(exc,ValueError) and str(exc) in allowed else type(exc).__name__),flush=True)
    sys.exit(2)
