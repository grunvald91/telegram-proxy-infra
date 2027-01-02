#!/usr/bin/env python3
"""Offline synthetic fixtures only; no source SSH, data, credentials, or real media."""
import datetime as dt, hashlib, importlib.util, json, os, sqlite3, subprocess, sys, tarfile, tempfile, unittest
from pathlib import Path
HERE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location("scoped",HERE/"flight-bandsync-final.py")
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class ScopeTest(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.base=Path(self.tmp.name).resolve()
        self.root=self.base/"root";self.root.mkdir();self.work=self.base/"work";self.work.mkdir()
        for rel in m.EXACT:
            p=self.root/rel;p.parent.mkdir(parents=True,exist_ok=True)
            if rel.endswith(("sync.db","discovery.sqlite3")):
                with sqlite3.connect(p) as c:
                    if rel.endswith("sync.db"):
                        for t in ("groups","group_members","group_audio_hash","pending_audio_uploads"):
                            c.execute("CREATE TABLE "+t+"(id INTEGER)")
                        c.execute("CREATE TABLE audio_objects(object_key TEXT,size_bytes INTEGER,content_hash TEXT)")
                    else:c.execute("CREATE TABLE cache(id INTEGER)")
            elif rel==m.CHANNEL_STATE:p.write_text(json.dumps({"channels":{"moscow":{"chat_id":-100001,"last_published_date":"2027-01-01"},"sochi":{"chat_id":-100002,"last_published_date":"2027-01-01"}}}))
            else:p.write_bytes(b"synthetic fixture only")
        self.db=self.root/"opt/bandsongbook-sync/sync.db"
        self.audio=self.root/"opt/bandsongbook-sync/audio_objects";self.audio.mkdir()
    def tearDown(self):self.tmp.cleanup()
    def add(self,key,payload=b"synthetic byte fixture",mtime=None,hash_override=None):
        p=self.audio/key;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(payload)
        if mtime is not None:os.utime(p,(mtime,mtime))
        with sqlite3.connect(self.db) as c:c.execute("INSERT INTO audio_objects VALUES(?,?,?)",(key,len(payload),hash_override or hashlib.sha256(payload).hexdigest()))
        return p
    def auth(self):
        return {"schema_version":1,"source":m.SOURCE,"confirmation":"FREEZE_RU188_FLIGHT_BANDSYNC_ONLY","requested_utc":m.now().isoformat().replace("+00:00","Z"),"target_ready":True,"operator_approved":True,"no_dual_writers":True}
    def test_authorization_scope(self):
        good=self.auth();m.authorize(good)
        for bad in ({**good,"source":"ru188"},{**good,"operator_approved":False},{**good,"requested_utc":"2000-01-01T00:00:00Z"},{**good,"unexpected":"mneby"}):
            with self.assertRaises(RuntimeError):m.authorize(bad)
        self.assertEqual(set(m.UNITS),{"flight-bot.service","flight-passenger-web.service","bandsongbook-sync.service"})
    def test_inventory_and_native_sqlite(self):
        cut=m.parse_time(m.CUTOFF).timestamp()
        self.add("fixture/old.bin",mtime=cut-60)
        self.add("fixture/new.bin",payload=b"new synthetic",mtime=cut+60)
        (self.audio/"unrelated.bin").write_bytes(b"excluded")
        data=self.root/"opt/flight_bot/data";data.mkdir();(data/"state.json").write_text("{}");(data/"old.py").write_text("not run")
        rows,snaps,scopes,counts,h,excluded=m.inventory(self.root,self.work)
        aud=[r for r in rows if r["kind"]=="bandsync-audio"]
        self.assertEqual(len(aud),2)
        self.assertEqual([x["selected"] for x in sorted(aud,key=lambda x:x["name"])],[True,False])
        self.assertEqual(counts["audio_objects"],2);self.assertEqual(len(snaps),2)
        publication=[r for r in rows if r["name"]=="rootfs/"+m.CHANNEL_STATE]
        self.assertEqual(len(publication),1)
        self.assertEqual(publication[0]["kind"],"legacy-state");self.assertTrue(publication[0]["selected"])
        self.assertEqual(publication[0]["sha256"],hashlib.sha256((self.root/m.CHANNEL_STATE).read_bytes()).hexdigest())
        self.assertGreaterEqual(excluded,1)
        self.assertFalse(any("unrelated" in x["name"] or "old.py" in x["name"] or "mnebyvpn" in x["name"] for x in rows))
        self.assertEqual(len({x["name"] for x in rows}),len(rows))
    def test_channel_state_missing_or_invalid_blocks_capture(self):
        p=self.root/m.CHANNEL_STATE
        raw=p.read_bytes()
        for bad in (
            {"channels":{"moscow":{"chat_id":-100001}}},
            {"channels":{"moscow":{"chat_id":-100001},"sochi":{"chat_id":-100001}}},
            {"channels":{"moscow":{"chat_id":-100001,"last_published_date":"not-a-date"},"sochi":{"chat_id":-100002}}},
            {"channels":{"moscow":{"chat_id":-100001,"secret":"unrelated"},"sochi":{"chat_id":-100002}}},
        ):
            p.write_text(json.dumps(bad))
            with self.assertRaises(RuntimeError):m.inventory(self.root,self.work)
        p.write_bytes(raw+b" "*32769)
        with self.assertRaises(RuntimeError):m.inventory(self.root,self.work)
        p.unlink()
        with self.assertRaises((RuntimeError,FileNotFoundError)):m.inventory(self.root,self.work)
    def test_hash_mismatch(self):
        self.add("fixture/x.bin",hash_override="0"*64)
        with self.assertRaises(RuntimeError):m.inventory(self.root,self.work)
    def test_traversal(self):
        with sqlite3.connect(self.db) as c:c.execute("INSERT INTO audio_objects VALUES(?,?,?)",("../escape",1,"0"*64))
        with self.assertRaises(RuntimeError):m.inventory(self.root,self.work)
    def test_duplicate(self):
        self.add("fixture/x.bin")
        with sqlite3.connect(self.db) as c:c.execute("INSERT INTO audio_objects SELECT * FROM audio_objects")
        with self.assertRaises(RuntimeError):m.inventory(self.root,self.work)
    def test_symlink(self):
        p=self.add("fixture/x.bin");p.unlink();p.symlink_to(self.root/"opt/flight_bot/.env")
        with self.assertRaises(RuntimeError):m.inventory(self.root,self.work)
    def test_archive_and_existing_seal_roundtrip(self):
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.hazmat.primitives import serialization
        f=self.root/"opt/flight_bot/.env";tar=self.base/"fixture.tar.gz";manifest={"entries":[]}
        with tarfile.open(tar,"w:gz") as t:m.archive_one(t,f,"rootfs/opt/flight_bot/.env",manifest)
        self.assertEqual(manifest["entries"][0]["sha256"],hashlib.sha256(f.read_bytes()).hexdigest())
        key=rsa.generate_private_key(public_exponent=65537,key_size=3072)
        pub=self.base/"pub.pem";priv=self.base/"priv.pem";pwd=self.base/"pwd"
        pub.write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo))
        passphrase=b"synthetic-test-only";pwd.write_bytes(passphrase)
        priv.write_bytes(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.BestAvailableEncryption(passphrase)))
        sealed=self.base/"fixture.mnebak";restored=self.base/"restored.tar.gz"
        with tar.open("rb") as src:subprocess.run([sys.executable,str(HERE/"mnebyvpn_seal.py"),"encrypt","--public-key",str(pub),"--output",str(sealed)],stdin=src,stdout=subprocess.DEVNULL,check=True)
        subprocess.run([sys.executable,str(HERE/"mnebyvpn_seal.py"),"decrypt","--private-key",str(priv),"--password-file",str(pwd),"--input",str(sealed),"--output",str(restored)],stdout=subprocess.DEVNULL,check=True)
        self.assertEqual(restored.read_bytes(),tar.read_bytes())
        tampered=self.base/"tampered.mnebak";b=bytearray(sealed.read_bytes());b[-1]^=1;tampered.write_bytes(b)
        bad=self.base/"bad.tar.gz";r=subprocess.run([sys.executable,str(HERE/"mnebyvpn_seal.py"),"decrypt","--private-key",str(priv),"--password-file",str(pwd),"--input",str(tampered),"--output",str(bad)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        self.assertNotEqual(r.returncode,0);self.assertFalse(bad.exists())
if __name__=="__main__":unittest.main()
