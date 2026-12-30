#!/usr/bin/env python3
"""Exercise the actual promotion script with mocked host services, never SSH."""
import os,pathlib,subprocess,tempfile,hashlib,tarfile,unittest
SCRIPT=pathlib.Path(__file__).with_name('mnebyvpn-de-web-promote.sh')
OLD='1'*40
NEW='2'*40
class PromotionTest(unittest.TestCase):
 def run_case(self, mode, old_sha=OLD):
  with tempfile.TemporaryDirectory() as d:
   p=pathlib.Path(d); b=p/'base'; b.mkdir(); private=b/'private'; private.mkdir(); (private/'web.env').write_text('NO_REAL_SECRETS=1\n'); (private/'web.env').chmod(0o600)
   root=b/'rootfs'; root.mkdir(); (root/'old').touch(); (b/'active_sha').write_text(old_sha+'\n')
   fake=p/'bin'; fake.mkdir()
   mock={
    'id':'echo 0',
    'df':"printf 'header\\nmock 2000000 1 1999999 1%% /\\n'",
    'awk':'case "$1" in *MemAvailable*) echo 900000;; *) exec /usr/bin/awk "$@";; esac',
    'systemctl':'''case "$1" in
      is-active) [[ "$*" != *offline-canary* ]] ;;
      show) case "$*" in *RootDirectory*) echo "$TEST_BASE/rootfs";; *User*) echo mnebyweb-app;; *MainPID*) echo 777;; esac ;;
      start|stop) echo "$*" >> "$TEST_TRACE";;
      *) exit 99;; esac''',
    'systemd-run':'''echo "$*" >> "$TEST_TRACE"; if [[ "$TEST_MODE" == watchdogfail && "$*" == *--on-active* ]]; then exit 1; fi''',
    'readlink':'if [[ "$1" == *777* ]]; then echo "net:[2]"; else echo "net:[1]"; fi',
    'nsenter':'''case "$*" in */readyz) echo 503;; *) [[ "$TEST_MODE" == canaryfail ]] && echo 500 || echo 200;; esac''',
    'curl':'''if [[ "$*" == *" -w "* ]]; then
      if [[ "$TEST_MODE" == cutoverfail && ! -e "$TEST_BASE/rootfs/old" ]]; then echo 500;
      elif [[ "$*" == *www.mnebyvpn.site* ]]; then echo 301; else echo 200; fi
    else
      if [[ "$TEST_MODE" == flagsfail && ! -e "$TEST_BASE/rootfs/old" ]]; then
        echo '{"checkoutEnabled":false,"loginEnabled":true,"emailLoginEnabled":true}'
      else echo '{"checkoutEnabled":true,"loginEnabled":true,"emailLoginEnabled":true}'; fi
    fi''',
    'sleep':':',
   }
   for key,val in mock.items():
    f=fake/key; f.write_text('#!/usr/bin/env bash\n'+val+'\n'); f.chmod(0o755)
   source=SCRIPT.read_text().replace('BASE=/opt/mnebyvpn-web-relocated','BASE="'+str(b)+'"').replace('/run/lock/mnebyvpn-de-web-deploy.lock',str(p/'lock'))
   cmd=p/'candidate.sh'; cmd.write_text(source)
   c=p/'root'; (c/'usr/local/bin').mkdir(parents=True); (c/'usr/local/bin/node').write_text('fake'); (c/'usr/local/bin/node').chmod(0o755)
   (c/'srv/mnebyvpn/apps/web/src').mkdir(parents=True); (c/'srv/mnebyvpn/apps/web/src/server.ts').write_text('fake')
   (c/'etc').mkdir(); archive=p/'rootfs.tar.gz'
   with tarfile.open(archive,'w:gz') as t: t.add(c,arcname='.')
   digest=hashlib.sha256(archive.read_bytes()).hexdigest()
   trace=p/'trace'
   env=dict(os.environ,PATH=str(fake)+':'+os.environ['PATH'],TEST_BASE=str(b),TEST_TRACE=str(trace),TEST_MODE=mode)
   r=subprocess.run(['bash',str(cmd),NEW,OLD,'prepare',str(archive),digest],env=env,capture_output=True,text=True,timeout=10)
   if r.returncode==0:
    self.assertEqual((b/'active_sha').read_text().strip(),OLD)
    self.assertEqual((b/'pending_de_release').read_text().strip(),OLD+' '+NEW)
    action='rollback' if mode=='externalfail' else 'finalize'
    r=subprocess.run(['bash',str(cmd),NEW,OLD,action],env=env,capture_output=True,text=True,timeout=10)
    self.assertFalse((b/'pending_de_release').exists(),r.stdout+r.stderr)
   return r, (b/'active_sha').read_text().strip(), (root/'old').exists(), trace.read_text() if trace.exists() else ''
 def test_success(self):
  r,sha,old,trace=self.run_case('ok'); self.assertEqual(r.returncode,0,r.stdout+r.stderr); self.assertEqual(sha,NEW); self.assertFalse(old); self.assertIn('DE_PUBLIC_PROMOTION=PASS',r.stdout); self.assertIn('--on-active=5min',trace)
 def test_canary_no_cutover(self):
  r,sha,old,trace=self.run_case('canaryfail'); self.assertNotEqual(r.returncode,0); self.assertEqual(sha,OLD); self.assertTrue(old); self.assertNotIn('stop mnebyvpn-web-relocated.service',trace)
 def test_cutover_failure_rolls_back(self):
  r,sha,old,trace=self.run_case('cutoverfail'); self.assertNotEqual(r.returncode,0); self.assertEqual(sha,OLD); self.assertTrue(old); self.assertIn('DE_ROLLBACK=PASS',r.stdout)
 def test_feature_flag_change_rolls_back(self):
  r,sha,old,trace=self.run_case('flagsfail'); self.assertNotEqual(r.returncode,0); self.assertEqual(sha,OLD); self.assertTrue(old); self.assertIn('DE_ROLLBACK=PASS',r.stdout)
 def test_watchdog_failure_rolls_back(self):
  r,sha,old,trace=self.run_case('watchdogfail'); self.assertNotEqual(r.returncode,0); self.assertEqual(sha,OLD); self.assertTrue(old); self.assertIn('DE_ROLLBACK=PASS',r.stdout)
 def test_external_failure_rolls_back(self):
  r,sha,old,trace=self.run_case('externalfail'); self.assertEqual(r.returncode,0,r.stdout+r.stderr); self.assertEqual(sha,OLD); self.assertTrue(old); self.assertIn('DE_EXTERNAL_ROLLBACK=PASS',r.stdout)
 def test_stale_active_sha_refuses(self):
  r,sha,old,trace=self.run_case('ok','3'*40); self.assertNotEqual(r.returncode,0); self.assertTrue(old); self.assertEqual(trace,'')
if __name__=='__main__': unittest.main()
