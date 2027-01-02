import importlib.util,pathlib,unittest
p=pathlib.Path(__file__).parents[1]/"ru62_fi_header_observe.py"
spec=importlib.util.spec_from_file_location("observe",p);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
class Header(unittest.TestCase):
 def test_exact_direction(self):
  self.assertEqual(m.direction("1234.00 IP 62.173.154.194.12345 > 217.11.167.91.51821: UDP, length 196"),"inbound")
  self.assertEqual(m.direction("1234.00 IP 217.11.167.91.51821 > 62.173.154.194.12345: UDP, length 92"),"outbound")
  for row in ("IP 62.173.154.195.12345 > 217.11.167.91.51821: UDP","IP 62.173.154.194.12345 > 217.11.167.91.51820: UDP","IP 217.11.167.91.51820 > 62.173.154.194.12345: UDP","unparsed"):
   self.assertIsNone(m.direction(row))
 def test_exact_bpf(self):
  self.assertEqual(m.FILTER,"ip and udp and ((src host 62.173.154.194 and dst host 217.11.167.91 and dst port 51821) or (src host 217.11.167.91 and src port 51821 and dst host 62.173.154.194))")
if __name__=="__main__":unittest.main()
