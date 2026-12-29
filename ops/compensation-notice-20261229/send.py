import os, re, json, sqlite3, fcntl, subprocess, urllib.request, urllib.error, sys
from pathlib import Path
KEY = "vpn_outage_20261227_10d"
SQL = """
BEGIN READ ONLY;
SET LOCAL statement_timeout='10s';
WITH grants AS (
  SELECT e.account_id,e.product,g.entitlement_id,g.old_expiry,g.new_expiry,
         g.credit_order_id,public.mnebyvpn_account_canonical_id(e.account_id) AS canonical
  FROM public.service_compensation_grants g JOIN public.entitlements e ON e.id=g.entitlement_id
  WHERE g.operation_key='vpn_outage_20261227_10d'
), recipients AS (
  SELECT canonical, public.mnebyvpn_account_telegram_id(canonical)::text AS telegram,
    EXISTS (SELECT 1 FROM public.mnebyvpn_account_member_ids(canonical) m(id)
        JOIN public.accounts a ON a.id=m.id WHERE a.email_address IS NOT NULL) AS has_email,
    count(*) AS grants
  FROM grants GROUP BY canonical
)
SELECT json_build_object('grants',(SELECT count(*) FROM grants),
 'accounts',(SELECT count(DISTINCT account_id) FROM grants),
 'vpn',(SELECT count(*) FROM grants WHERE product='vpn'),
 'dns',(SELECT count(*) FROM grants WHERE product='smart_dns'),
 'valid',(SELECT bool_and(new_expiry-old_expiry=interval '864000 seconds') FROM grants),
 'recipients', (SELECT json_agg(row_to_json(r) ORDER BY canonical) FROM recipients r));
COMMIT;
"""
def main():
    os.umask(0o077)
    result = subprocess.run(["docker","exec","-i","mnebyvpn-stage-postgres","psql","-qAtX","-v","ON_ERROR_STOP=1","-U","mnebyvpn_stage","-d","mnebyvpn_stage"],
        input=SQL,text=True,capture_output=True,timeout=25)
    if result.returncode: raise RuntimeError("cohort_query_failed")
    data=json.loads(result.stdout)
    rows=data["recipients"]
    if data["grants"]!=4 or data["accounts"]!=3 or data["vpn"]!=3 or data["dns"]!=1 or data["valid"] is not True or not isinstance(rows,list) or len(rows)!=3:
        raise RuntimeError("unexpected_compensation_cohort")
    ids=[r["telegram"] for r in rows if r["telegram"] is not None]
    if len(set(ids))!=len(ids) or any(not re.fullmatch(r"[1-9][0-9]{0,15}",i) for i in ids):
        raise RuntimeError("invalid_telegram_recipients")
    if any(not re.fullmatch(r"[0-9a-f-]{36}",str(r["canonical"])) for r in rows):
        raise RuntimeError("invalid_account")
    print("COHORT_VERIFIED=3 GRANTS=4",flush=True)
    env=Path("/opt/mnebyvpn/bot/web.env").read_text()
    tokens=re.findall(r"^TELEGRAM_TOKEN_BOT=([0-9]{5,20}:[A-Za-z0-9_-]{25,})$",env,re.M)
    if len(tokens)!=1: raise RuntimeError("bot_token_unavailable")
    token=tokens[0]
    # Avoid logging Telegram responses or IDs. Only the exact historical cohort receives service notice.
    url="https://api.telegram.org/bot"+token+"/sendMessage"
    msg="Здравствуйте! В качестве компенсации за недавние перебои в работе VPN мы добавили к вашей подписке 10 бонусных дней бесплатно. Срок действия уже продлён, никаких дополнительных действий с вашей стороны не требуется. Приносим извинения за неудобства и благодарим за ваше терпение!\n\nКоманда MNEBYVPN"
    base=Path("/var/lib/mnebyvpn-compensation-notices")
    base.mkdir(mode=0o700,exist_ok=True)
    if base.is_symlink() or base.stat().st_uid!=0 or base.stat().st_mode & 0o077:
        raise RuntimeError("unsafe_receipt_directory")
    with (base/"lock").open("a") as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        db=sqlite3.connect(base/"receipts.sqlite")
        db.execute("CREATE TABLE IF NOT EXISTS receipts (operation TEXT NOT NULL, account TEXT NOT NULL, status TEXT NOT NULL, message_id INTEGER, PRIMARY KEY(operation,account))")
        db.commit()
        counts={"sent":0,"missing_telegram":0,"missing_with_email":0,"rejected":0,"uncertain":0,"rate_limited":0}
        for row in rows:
            key=(KEY,row["canonical"])
            prior=db.execute("SELECT status FROM receipts WHERE operation=? AND account=?",key).fetchone()
            if prior:
                status=prior[0]
                counts[status if status in counts else "uncertain"]+=1
                continue
            if row["telegram"] is None:
                counts["missing_telegram"]+=1
                counts["missing_with_email"]+=bool(row["has_email"])
                continue
            # Reserve durably before calling Telegram. Ambiguous failures never auto-resend.
            db.execute("INSERT INTO receipts(operation,account,status) VALUES (?,?,'uncertain')",key); db.commit()
            request=urllib.request.Request(url,method="POST",
                data=json.dumps({"chat_id":row["telegram"],"text":msg,"link_preview_options":{"is_disabled":True}},ensure_ascii=False).encode("utf-8"),
                headers={"Content-Type":"application/json"})
            status="uncertain"; message_id=None
            try:
                with urllib.request.urlopen(request,timeout=12) as response:
                    answer=json.load(response)
                    if answer.get("ok") is True and str(answer.get("result",{}).get("chat",{}).get("id"))==row["telegram"] and isinstance(answer.get("result",{}).get("message_id"),int):
                        status="sent"; message_id=answer["result"]["message_id"]
            except urllib.error.HTTPError as error:
                if error.code in (400,403): status="rejected"
                elif error.code==429: status="rate_limited"
            except Exception:
                pass
            db.execute("UPDATE receipts SET status=?,message_id=? WHERE operation=? AND account=?",(status,message_id,*key)); db.commit()
            counts[status]+=1
        print("NOTICE_COUNTS="+json.dumps(counts,sort_keys=True),flush=True)
        db.close()
        if counts["sent"]!=3: sys.exit(3)
try:
    main()
except Exception:
    print("COMPENSATION_NOTICE_FAILED_SAFE",flush=True)
    sys.exit(2)
