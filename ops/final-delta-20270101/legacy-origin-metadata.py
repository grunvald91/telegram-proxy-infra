import json,pathlib,re,subprocess
from pathlib import Path
roots=["/opt/mishkin-krd-bot","/opt/dating_bot","/opt/flight_bot","/opt/wb-ozon-avito-bot","/opt/bandsongbook-sync"]
rows=[]
for root in roots:
 p=Path(root)/".git/config";row={"root":root,"git_config_present":p.is_file() and not p.is_symlink(),"github_repo":None}
 if row["git_config_present"]:
  try:
   r=subprocess.run(["/usr/bin/git","config","--file",str(p),"--get","remote.origin.url"],capture_output=True,text=True,timeout=5);u=r.stdout.strip()
   m=re.fullmatch(r"(?:https://(?:[^/@\s]+@)?github\.com/|git@github\.com:)([A-Za-z0-9_-]{1,80})/([A-Za-z0-9_.-]{1,100})",u)
   if m and m.group(1).lower()=="grunvald91":row["github_repo"]="grunvald91/"+m.group(2).removesuffix(".git")
  except Exception:pass
 rows.append(row)
print(json.dumps({"source":"ru188","metadata_only":True,"old_code_read":False,"secret_values_printed":False,"remotes":rows},sort_keys=True))
