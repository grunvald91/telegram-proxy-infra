import base64,datetime as dt,hashlib,json,os,subprocess,tempfile,unittest
from pathlib import Path
from verify_protected_backup import transcript,verify
NOW=1800000000
def stamp(t):return dt.datetime.fromtimestamp(t,dt.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00","Z")
class Backup(unittest.TestCase):
    def test_signer_provenance_age_and_tamper(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);key=root/"signer.pem";pub=root/"signer.der";manifest=root/"manifest.json";cipher=root/"fixture.age"
            subprocess.run(["openssl","genpkey","-algorithm","ED25519","-out",str(key)],check=True,capture_output=True)
            pub.write_bytes(subprocess.check_output(["openssl","pkey","-in",str(key),"-pubout","-outform","DER"]))
            # Deliberately synthetic opaque ciphertext fixture, not an actual
            # decryptable or restorable archive. Verifier proves only bytes.
            raw=b"age-encryption.org/v1\n"+bytes(range(256))*2;cipher.write_bytes(raw)
            for p in (pub,cipher):p.chmod(0o600)
            sha=lambda b:hashlib.sha256(b).hexdigest()
            m={"schemaVersion":1,"backupType":"postgresql-data","capturedAt":stamp(NOW-60),"sourceIdentity":"fixture-controller",
            "appCommit":"a"*40,"infraCommit":"b"*40,"postgresVersion":"17.6","schemaMigration":173,
            "ciphertextSha256":sha(raw),"ciphertextBytes":len(raw),"encryptionFormat":"age-v1","recipientFingerprint":"c"*64,"artifactId":"fixture-immutable-0001","signature":"A"*86}
            msg=root/"msg";msg.write_bytes(transcript(m))
            m["signature"]=base64.urlsafe_b64encode(subprocess.check_output(["openssl","pkeyutl","-sign","-inkey",str(key),"-rawin","-in",str(msg)])).decode().rstrip("=")
            manifest.write_text(json.dumps(m));manifest.chmod(0o600)
            args=(manifest,cipher,pub,sha(pub.read_bytes()),m["appCommit"],m["infraCommit"],m["recipientFingerprint"])
            result=verify(*args,now=NOW,max_age_seconds=3600,min_schema=173)
            self.assertTrue(result["ciphertextVerified"]);self.assertFalse(result["restoreVerified"]);self.assertFalse(result["decryptionPerformed"])
            for kw in ({"now":NOW+4000,"max_age_seconds":3600,"min_schema":173},{"now":NOW,"max_age_seconds":3600,"min_schema":174}):
                with self.assertRaises(ValueError):verify(*args,**kw)
            cipher.write_bytes(raw[:-1]+b"x")
            with self.assertRaises(ValueError):verify(*args,now=NOW,max_age_seconds=3600,min_schema=173)
            cipher.write_bytes(raw)
            manifest.write_text(json.dumps(m|{"sourceIdentity":"other-controller"}))
            with self.assertRaises(subprocess.SubprocessError):verify(*args,now=NOW,max_age_seconds=3600,min_schema=173)
            manifest.write_text(json.dumps(m));cipher.chmod(0o644)
            with self.assertRaises(ValueError):verify(*args,now=NOW,max_age_seconds=3600,min_schema=173)
