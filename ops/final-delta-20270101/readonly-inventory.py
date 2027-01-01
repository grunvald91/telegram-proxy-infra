#!/usr/bin/env python3
"""Bounded read-only migration delta inventory. No secrets, DB writes or code retrieval."""
import argparse,datetime as dt,json,os,re,stat,subprocess,sys
from pathlib import Path
HOSTS={"servgo155":"155.212.162.47","ru188":"188.120.254.223","eunoia157":"157.22.203.28"}
SINCE={"servgo155":"2027-01-01T13:05:23Z","ru188":"2027-01-01T12:01:05Z","eunoia157":"2027-01-01T06:28:14Z"}
SCOPES={
"servgo155":{"product_volume":("/var/lib/docker/volumes/ai-growth-os_company_products/_data","2027-01-01T12:53:24Z"),"owner_mail":("/var/lib/servgo-owner-mail","2027-01-01T13:05:23Z"),"photo_cache":("/var/lib/servgo-photo-cache","2027-01-01T13:05:23Z"),"booking_media":("/opt/booking_bot/webapp/static/media_cache","2027-01-01T13:05:23Z"),"runtime_env":("/etc/servgo","2027-01-01T13:05:23Z")},
"ru188":{"dns_policy":("/etc/mnebydns","2027-01-01T12:01:05Z"),"telemt":("/etc/telemt","2027-01-01T12:01:05Z"),"controller":("/var/lib/mnebyvpn","2027-01-01T12:01:05Z"),"vpn_nodekit":("/var/lib/mnebyvpn-nodekit","2027-01-01T12:01:05Z")},
"eunoia157":{"eunoia_data":("/opt/eunoia/data","2027-01-01T06:28:14Z"),"uploads":("/var/lib/docker/volumes/eunoia_uploads_data/_data","2027-01-01T06:28:14Z"),"qdrant":("/var/lib/docker/volumes/eunoia_qdrant_data/_data","2027-01-01T06:28:14Z"),"dsh_state":("/srv/dsh-agent/state","2027-01-01T12:41:44Z"),"dsh_config":("/srv/dsh-agent/config","2027-01-01T12:41:44Z"),"dsh_work_quarantine":("/srv/dsh-agent/work","2027-01-01T12:41:44Z")}}
SERVICE_RE=re.compile(r"(servgo|ai-growth|ai_growth|booking|mneby|telegram|telemt|mtproxy|mtproto|flight|sushef|elitles|dsh|eunoia|bandbook|bandsong|bot|mail|postfix|dovecot|nginx|caddy|xray|awg|wireguard|dns)",re.I)
SAFE_NAME=re.compile(r"[A-Za-z0-9][A-Za-z0-9_.@:-]{0,100}")
KEY_TABLES={"entitlements","orders","vpn_subscription_links","personal_dns_credentials","dns_mtproxy_bonus_credentials","vpn_awg_command_outbox","vpn_purchase_notifications","vpn_expiry_reminders","personal_dns_query_reservations","tasks","jobs","outbox","appointments","bookings","scheduled_publications","publications","messages","conversations","users","payments","mail_messages","campaigns","notification_queue","notifications"}
def call(args,timeout=10,stdin=None):
    r=subprocess.run(args,input=stdin,capture_output=True,text=True,timeout=timeout,check=True);return r.stdout
def timestamp(t):
    return dt.datetime.fromtimestamp(t,dt.timezone.utc).isoformat().replace("+00:00","Z") if t else None
def scan(path,since):
    p=Path(path);cut=dt.datetime.fromisoformat(since.replace("Z","+00:00")).timestamp()
    if not p.exists() or p.is_symlink():return {"present":False}
    count=changed=bytes_changed=latest=0
    for folder,dirs,files in os.walk(p,followlinks=False):
        dirs[:]=[d for d in dirs if d not in {".git","node_modules",".venv","__pycache__",".cache"}]
        for name in files:
            q=Path(folder)/name
            try:s=q.lstat()
            except OSError:continue
            if not stat.S_ISREG(s.st_mode):continue
            count+=1;latest=max(latest,s.st_mtime)
            if s.st_mtime>=cut:changed+=1;bytes_changed+=s.st_size
            if count>=100000:return {"present":True,"files_at_least":count,"changed_at_least":changed,"changed_bytes_at_least":bytes_changed,"latest_mtime_utc":timestamp(latest),"bounded":True}
    return {"present":True,"files":count,"changed_since":since,"changed_files":changed,"changed_bytes":bytes_changed,"latest_mtime_utc":timestamp(latest),"bounded":False}
def clusters():
    result=[]
    try:
        for l in call(["/usr/bin/pg_lsclusters","--no-header"]).splitlines():
            f=l.split()
            if len(f)>=4 and f[3]=="online" and f[2].isdigit():
                port=f[2]
                result.append(("host",lambda db,p=port:["/usr/sbin/runuser","-u","postgres","--","psql","-p",p,"-d",db,"-XAt","-v","ON_ERROR_STOP=1"]))
    except Exception:pass
    try:
        for l in call(["/usr/bin/docker","ps","--format","{{.Names}}\t{{.Image}}"]).splitlines():
            f=l.split("\t")
            if len(f)!=2 or not SAFE_NAME.fullmatch(f[0]) or not re.search(r"(^|[/])(?:postgres|postgis|pgvector)(?:[:/@-]|$)",f[1],re.I):continue
            name=f[0]
            result.append(("docker",lambda db,n=name:["/usr/bin/docker","exec","-i",n,"sh","-c",'exec psql -XAt -v ON_ERROR_STOP=1 -U "${POSTGRES_USER:-postgres}" -d "${1:-${POSTGRES_DB:-postgres}}"',"_",db]))
    except Exception:pass
    return result
def query(command,sql):
    raw=call(command,timeout=8,stdin="BEGIN READ ONLY; SET LOCAL statement_timeout='1200ms'; "+sql+"; ROLLBACK;\n")
    for x in raw.splitlines():
        if x.startswith("{") or x.startswith("["):return json.loads(x)
    raise RuntimeError("aggregate query absent")
def classify(name):
    for x in ("mneby","servgo","ai_growth","booking","eunoia","flight","sushef","elitles","bandbook","dsh"):
        if x in name.lower():return x
    return "other"
def db_inventory(source):
    output=[];errors=0;remaining=50
    for ci,(kind,cmd) in enumerate(clusters()):
        try:dbs=query(cmd(""),"SELECT coalesce(json_agg(datname ORDER BY datname),'[]'::json) FROM pg_database WHERE datallowconn AND NOT datistemplate")
        except Exception:
            try:dbs=query(cmd("postgres"),"SELECT coalesce(json_agg(datname ORDER BY datname),'[]'::json) FROM pg_database WHERE datallowconn AND NOT datistemplate")
            except Exception:errors+=1;continue
        for di,db in enumerate(dbs[:50]):
            if not re.fullmatch(r"[A-Za-z0-9_.-]{1,100}",db):errors+=1;continue
            try:
                stats=query(cmd(db),"SELECT json_build_object('tables',count(*),'estimated_live_rows',coalesce(sum(n_live_tup),0),'inserts_since_stats_reset',coalesce(sum(n_tup_ins),0),'updates_since_stats_reset',coalesce(sum(n_tup_upd),0),'deletes_since_stats_reset',coalesce(sum(n_tup_del),0)) FROM pg_stat_user_tables")
                tbl=query(cmd(db),"SELECT coalesce(json_agg(json_build_object('table',relname,'estimated_rows',n_live_tup,'inserts',n_tup_ins,'updates',n_tup_upd,'deletes',n_tup_del) ORDER BY relname),'[]'::json) FROM pg_stat_user_tables WHERE schemaname='public' AND relname IN ("+",".join("'"+x+"'" for x in sorted(KEY_TABLES))+")")
                recent=[]
                if remaining>0 and tbl:
                    names={x["table"] for x in tbl if x["table"] in KEY_TABLES and int(x.get("estimated_rows",0))<=100000}
                    if names:
                        cols=query(cmd(db),"SELECT coalesce(json_agg(json_build_object('table',table_name,'column',column_name,'type',data_type)),'[]'::json) FROM information_schema.columns WHERE table_schema='public' AND table_name IN ("+",".join("'"+x+"'" for x in sorted(names))+") AND column_name IN ('updated_at','modified_at','created_at','state','status')")
                        maps={}
                        for x in cols:maps.setdefault(x["table"],{})[x["column"]]=x["type"]
                        for table,cmap in sorted(maps.items()):
                            if remaining<=0:break
                            ts=next((x for x in ("updated_at","modified_at","created_at") if cmap.get(x,"").startswith("timestamp")),None)
                            state=next((x for x in ("state","status") if x in cmap),None)
                            if not ts and not state:continue
                            remaining-=1;row={"table":table}
                            try:
                                if ts:
                                    assert ts in {"updated_at","modified_at","created_at"} and table in KEY_TABLES
                                    agg=query(cmd(db),f"SELECT json_build_object('rows',count(*),'changed_since',count(*) FILTER (WHERE {ts} >= '" + SINCE[source] + f"'),'latest',max({ts})) FROM public.{table}")
                                    row.update({"timestamp_column":ts,"change_baseline":SINCE[source],"aggregate":agg})
                                if state and re.search(r"(outbox|queue|job|task|publication|order|entitlement|credential|reservation|notification)",table):
                                    g=query(cmd(db),f"SELECT coalesce(json_agg(json_build_object('state',v,'count',n)),'[]'::json) FROM (SELECT {state}::text AS v,count(*) AS n FROM public.{table} GROUP BY {state} LIMIT 20) q")
                                    safe={}
                                    for x in g:
                                        v=x["state"];label=v if isinstance(v,str) and re.fullmatch(r"[A-Za-z][A-Za-z_ -]{0,35}",v) else "OTHER"
                                        safe[label]=safe.get(label,0)+x["count"]
                                    row["state_counts"]=safe
                                recent.append(row)
                            except Exception:errors+=1
                output.append({"cluster":ci,"database_index":di,"database_class":classify(db),"stats":stats,"key_tables":tbl[:40],"recent_exact":recent})
            except Exception:errors+=1
    return {"databases":output,"errors":errors,"stats_are_estimates_not_delta_proof":True}
def services():
    units=[];containers=[]
    try:
        for l in call(["/usr/bin/systemctl","list-units","--type=service","--state=running","--no-legend","--plain","--no-pager"]).splitlines():
            f=l.split()
            if f and SAFE_NAME.fullmatch(f[0]) and SERVICE_RE.search(f[0]) and not re.search(r"[0-9a-f]{16,}|[0-9]{9,}",f[0]):units.append(f[0])
    except Exception:pass
    try:
        for n in call(["/usr/bin/docker","ps","--format","{{.Names}}"]).splitlines():
            if SAFE_NAME.fullmatch(n) and SERVICE_RE.search(n) and not re.search(r"[0-9a-f]{16,}|[0-9]{9,}",n):containers.append(n)
    except Exception:pass
    return {"running_systemd":sorted(units),"running_docker":sorted(containers)}
def main():
    p=argparse.ArgumentParser();p.add_argument("--source",choices=sorted(HOSTS),required=True);a=p.parse_args()
    addresses={x.get("local") for i in json.loads(call(["/usr/sbin/ip","-j","-4","addr","show"])) for x in i.get("addr_info",[])}
    if HOSTS[a.source] not in addresses:raise RuntimeError("wrong source")
    out={"source":a.source,"checked_utc":dt.datetime.now(dt.timezone.utc).isoformat(),"baseline_utc":SINCE[a.source],"services":services(),"filesystem":{k:scan(path,since) for k,(path,since) in SCOPES[a.source].items()},"database":db_inventory(a.source),"no_mutation":True}
    print(json.dumps(out,sort_keys=True),flush=True)
if __name__=="__main__":
    try:main()
    except Exception:
        print("READONLY_DELTA_INVENTORY_BLOCKED",file=sys.stderr);sys.exit(2)
