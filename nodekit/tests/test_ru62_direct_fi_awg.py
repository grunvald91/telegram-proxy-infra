import unittest,sys,pathlib
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
import ru62_direct_fi_awg as m
class Test(unittest.TestCase):
 def test_exact_direct_config(self):
  k="A"*43+"="
  data={"nodeId":"fi-test-01","hostname":"fi.mnebyvpn.site","port":51821,"serverPublicKey":k,"headerKey":k,"clientIp":m.CLIENT}
  s=m.config(data,k)
  self.assertIn("Endpoint = 217.11.167.91:51821",s)
  self.assertIn("Table = off",s)
  self.assertIn("AllowedIPs = 10.73.91.1/32",s)
  self.assertNotIn("0.0.0.0/0",s)
  data["clientIp"]="10.73.91.2"
  with self.assertRaises(RuntimeError):m.config(data,k)
if __name__=="__main__":unittest.main()
