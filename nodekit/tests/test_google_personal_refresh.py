import importlib.util
import json
from pathlib import Path
import sys
from types import ModuleType
import unittest
from unittest.mock import patch

NODEKIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(NODEKIT))


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


runtime = ModuleType('fi_routed_runtime')
runtime.atomic_snapshot = lambda *_: None
runtime.country_corefile = lambda raw: raw.replace(b'/fi-regional-tls/', b'/fi-country-tls-v2/')
with patch.dict(sys.modules, {'fi_routed_runtime': runtime}):
    fi = load('fixture_fi_refresh', NODEKIT / 'google_fi_personal_refresh.py')
de = load('fixture_de_refresh', NODEKIT.parent / 'scripts/mnebydns-google-de-personal.py')


class GooglePersonalRefreshTests(unittest.TestCase):
    def test_fi_waits_for_dns_before_reopening_sockets(self):
        with (patch.object(fi, 'command') as command,
              patch.object(fi, 'active', return_value=True),
              patch.object(fi, 'wire_query', return_value=(0, 1, [fi.FI])),
              patch.object(fi, 'healthy', return_value=True)):
            fi.start()
        self.assertEqual([c.args for c in command.call_args_list], [
            ('systemctl', 'stop', *fi.SOCKETS),
            ('systemctl', 'restart', fi.DNS),
            ('systemctl', 'restart', fi.SNI),
            ('systemctl', 'start', *fi.SOCKETS),
        ])

    def test_fi_can_restore_an_enabled_runtime_after_a_failed_restart(self):
        with (patch.object(fi, 'command', return_value=b'enabled\n') as command,
              patch.object(fi, 'active', return_value=True),
              patch.object(fi, 'wire_query', return_value=(0, 1, [fi.FI])),
              patch.object(fi, 'verify_public_dot') as public_tls,
              patch.object(fi, 'healthy', return_value=True)):
            fi.restore_existing_runtime()
        public_tls.assert_called_once_with()
        self.assertEqual([c.args for c in command.call_args_list[-3:]], [
            ('systemctl', 'start', fi.DNS),
            ('systemctl', 'start', fi.SNI),
            ('systemctl', 'start', *fi.SOCKETS),
        ])

    def test_fi_recovers_previously_served_routes_without_a_second_cutover(self):
        with (patch.object(fi, 'read', return_value=b'{"hosts":["flow-content.google","flow.google"]}'),
              patch.object(fi, 'generate', return_value=(None, ['flow-content.google'])),
              patch.object(fi, 'healthy', return_value=False),
              patch.object(fi, 'restore_existing_runtime') as restore,
              patch.object(fi, 'verify', return_value=[]) as verify,
              patch.object(fi, 'apply') as apply):
            fi.refresh(Path('/synthetic'))
        restore.assert_called_once_with()
        verify.assert_called_once_with(['flow.google'])
        apply.assert_not_called()

    def test_docker_mount_order_is_not_configuration_drift(self):
        a = {'Destination': '/one', 'Source': '/existing', 'RW': False}
        b = {'Destination': '/two', 'Source': '/other', 'RW': True}
        self.assertEqual(de.mounts({'Mounts': [a, b]}), de.mounts({'Mounts': [b, a]}))
        self.assertNotEqual(de.mounts({'Mounts': [a, b]}),
                            de.mounts({'Mounts': [b, dict(a, RW=True)]}))

    def test_de_preserves_rules_and_skips_already_covered_names(self):
        raw, added = de.extend(b'["*.google.com","private.example.org"]',
                               ['flow-content.google', 'flow.google', 'flow.google.com', 'google.com'])
        self.assertEqual(added, ['flow-content.google', 'flow.google', 'google.com'])
        self.assertEqual(json.loads(raw), ['*.google.com', 'private.example.org', 'flow-content.google',
                                          'flow.google', 'google.com'])
        with self.assertRaises(RuntimeError):
            de.extend(raw, ['*.google', 'flow.google'])

    def test_fi_rebuilds_bundle_and_keeps_unrelated_rules(self):
        base = ('tls://.:8853 {\n  bind 127.0.0.1\n'
                '  tls /test/fi-regional-tls/fullchain.pem /test/fi-regional-tls/privkey.pem\n'
                '  forward . tls://1.1.1.1 tls://1.0.0.1 {\n    tls_servername cloudflare-dns.com\n  }\n}\n')
        old = {'exact': ['old.example.org'], 'families': ['google.com']}
        policy = json.dumps(old).encode()
        core = fi.render_core(old, base).encode()
        nginx = fi.render_nginx(old).encode()
        manifest = json.dumps({'config_sha256': dict(zip(fi.BUNDLE, map(fi.checksum, (policy, core, nginx)))),
                               'local_canary_verified': True, 'public_activation': False}).encode()
        country = runtime.country_corefile(core.replace(b':18855', b':8853'))
        before = (policy, core, nginx, manifest, country, fi.production_nginx(nginx))
        source = {'hosts': ['flow-content.google', 'flow.google', 'flow.google.com'], 'core_sha256': 'a' * 64}
        after, names = fi.generate(before, base, source)
        self.assertEqual(names, ['flow-content.google', 'flow.google'])
        self.assertEqual(json.loads(after[0]), {'exact': ['flow-content.google', 'flow.google', 'old.example.org'],
                                              'families': ['google.com']})
        self.assertEqual(json.loads(after[3])['config_sha256'], dict(zip(fi.BUNDLE, map(fi.checksum, after[:3]))))
        self.assertIn(b'flow.google $ssl_preread_server_name:443;', after[-1])
        self.assertIn(b'flow-content.google $ssl_preread_server_name:443;', after[-1])
        self.assertIn(b'/fi-country-tls-v2/', after[-2])
        with self.assertRaisesRegex(RuntimeError, 'active_fi_config_drift'):
            fi.generate(before[:-1] + (b'invalid',), base, source)

    def test_full_catalog_rebuilds_families_and_removes_obsolete_exact(self):
        base=('tls://.:8853 {\n  bind 127.0.0.1\n'
              '  forward . tls://1.1.1.1 tls://1.0.0.1 {\n  }\n}\n')
        old={'exact':sorted('host'+str(i)+'.example.net' for i in range(510)),
             'families':['google.com']}
        policy=json.dumps(old).encode()
        core=fi.render_core(old,base).encode()
        nginx=fi.render_nginx(old).encode()
        manifest=json.dumps({'config_sha256':dict(zip(fi.BUNDLE,map(fi.checksum,(policy,core,nginx)))),
                             'local_canary_verified':True,'public_activation':False}).encode()
        before=(policy,core,nginx,manifest,runtime.country_corefile(core.replace(b':18855',b':8853')),
                fi.production_nginx(nginx))
        target={'exact':old['exact'][1:],'families':['chatgpt.site','google.com']}
        rules=sorted(set(target['exact'])|set(target['families'])|{'*.'+n for n in target['families']})
        raw=(json.dumps(rules,separators=(',',':'),ensure_ascii=True)+'\n').encode()
        source={'catalog':target,'core_sha256':'a'*64,'policy_sha256':fi.checksum(raw)}
        after,changes=fi.generate(before,base,source)
        self.assertEqual(changes,sorted([old['exact'][0],'chatgpt.site']))
        self.assertEqual(json.loads(after[0]),target)
        self.assertIn(b'.chatgpt.site $ssl_preread_server_name:443;',after[-1])
        self.assertNotIn((old['exact'][0]+' $ssl_preread_server_name:443;').encode(),after[-1])
        self.assertEqual(fi.generate(after,base,source),(after,[]))
        with self.assertRaises(RuntimeError):fi.generate(before,base,dict(source,policy_sha256='0'*64))

    def test_full_verification_keeps_nested_family_samples(self):
        old={'exact':[], 'families':['old.example.net']}
        new={'exact':['host'+str(i)+'.example.net' for i in range(100)],
             'families':['chatgpt.site']}
        expected={kind:'routed' if kind=='A' else 'empty' for kind in fi.RR}
        with (patch.object(fi,'dns_probe',return_value=expected) as probe,
              patch.object(fi,'wire_query',return_value=(3,0,[])) as direct,
              patch.object(fi,'verify',return_value=[]) as verify):
            self.assertEqual(fi.verify_full(old,new),[])
        names={c.args[0] for c in probe.call_args_list}
        self.assertIn('chatgpt.site',names)
        self.assertIn('qa.sync.chatgpt.site',names)
        self.assertIn('qa.sync.old.example.net',{c.args[0] for c in direct.call_args_list})
        self.assertLessEqual(len(probe.call_args_list)+len(direct.call_args_list),40)
        self.assertIn('pocket-grove.hedgehoglw.chatgpt.site',verify.call_args.args[0])

    def test_full_noop_requires_live_verification_without_restart(self):
        catalog={'exact':[], 'families':['chatgpt.site']}
        before=(json.dumps(catalog).encode(),)*6
        source=json.dumps({'catalog':catalog}).encode()
        with (patch.object(fi,'read',side_effect=[source,*before,b'private']),
              patch.object(fi,'generate',return_value=(before,[])),
              patch.object(fi,'healthy',return_value=True),
              patch.object(fi,'verify_full',return_value=['broken']),
              patch.object(fi,'apply') as apply):
            with self.assertRaisesRegex(RuntimeError,'shared_fi_noop_live_verification_failed'):
                fi.refresh(Path('/synthetic'))
        apply.assert_not_called()
