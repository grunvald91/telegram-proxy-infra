import tempfile,pathlib,sqlite3,sys,os,io,tarfile,hashlib,subprocess,importlib.util
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
root=pathlib.Path(__file__).parent
spec=importlib.util.spec_from_file_location("backup",root/"migration-backup.py");m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
with tempfile.TemporaryDirectory() as d:
 p=pathlib.Path(d);source=p/"fixture.sqlite";work=p/"work";work.mkdir()
 with sqlite3.connect(source) as db:db.execute("create table t(x)");db.execute("insert into t values(1)")
 snap=m.sqlite_snapshots([source],work);assert len(snap)==1
 with sqlite3.connect(snap[source]) as db:assert db.execute("select x from t").fetchall()==[(1,)]
 manifest={"entries":[]};data=io.BytesIO()
 with tarfile.open(fileobj=data,mode="w") as tar:m.archive_one(tar,snap[source],"rootfs/fixture.sqlite",manifest,original=source)
 assert manifest["entries"][0]["sha256"]==m.hash_file(snap[source])
 key=rsa.generate_private_key(public_exponent=65537,key_size=3072)
 public=p/"public.pem";private=p/"private.pem";password=p/"password";cipher=p/"cipher.mnebak";plain=p/"restored"
 public.write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo))
 private.write_bytes(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.BestAvailableEncryption(b"fixture-only")))
 password.write_bytes(b"fixture-only")
 subprocess.run([sys.executable,str(root/"mnebyvpn_seal.py"),"encrypt","--public-key",str(public),"--output",str(cipher)],input=data.getvalue(),check=True,capture_output=True)
 subprocess.run([sys.executable,str(root/"mnebyvpn_seal.py"),"decrypt","--private-key",str(private),"--password-file",str(password),"--input",str(cipher),"--output",str(plain)],check=True,capture_output=True)
 assert plain.read_bytes()==data.getvalue()
 print("SYNTHETIC_SEALED_SQLITE_RESTORE_PASS")

# Logical engine volumes must not be copied as generic application data.
from unittest.mock import patch
def fake_call(args,**kw):
 if args[2]=="ls":return "mneby-postgres-data\nflight-uploads\n"
 name=args[-1];return "local\t/var/lib/docker/volumes/"+name+"/_data\n"
with patch.object(m,"call",side_effect=fake_call):
 paths,inv=m.docker_volume_scope()
 assert not any("postgres" in str(x) for x in paths)
 assert [x["status"] for x in inv if x["name"]=="mneby-postgres-data"]==["engine_volume_excluded"]
assert m.include(pathlib.Path("/etc/flight-bot"),pathlib.Path("/etc/flight-bot/custom"))
print("SUPPLEMENT_SCOPE_PASS")
