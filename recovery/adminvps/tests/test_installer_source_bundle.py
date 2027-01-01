import os,subprocess,tempfile,unittest
from pathlib import Path
from installer_source_bundle import build
from install_replacement_bundle import digest
class InstallerSource(unittest.TestCase):
    def test_only_reviewed_source_and_import_in_isolation(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder)/"installer";m=build(root)
            for p,h in m["files"].items():self.assertEqual(digest((root/p).read_bytes()),h)
            self.assertTrue(m["sourceOnly"]);self.assertFalse(m["started"])
            env=os.environ|{"PYTHONPATH":str(root/"nodekit")+":"+str(root/"recovery/adminvps"),"PYTHONDONTWRITEBYTECODE":"1"}
            subprocess.run(["/usr/bin/python3",str(root/"recovery/adminvps/install_replacement_bundle.py"),"--help"],cwd=folder,env=env,check=True,capture_output=True)
