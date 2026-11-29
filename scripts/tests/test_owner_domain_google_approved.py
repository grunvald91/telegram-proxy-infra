from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import unittest
from unittest.mock import patch

spec = spec_from_file_location('google_approved', Path(__file__).resolve().parents[1] /
                               'mnebydns-owner-google-approved.py')
assert spec and spec.loader
approved = module_from_spec(spec)
spec.loader.exec_module(approved)

CORE = ('tls://.:853 {\n    template IN A gemini.google.com {\n'
        '        match ^gemini[.]google[.]com[.]$\n'
        '        answer "{{ .Name }} 20 IN A 188.120.254.223"\n'
        '        fallthrough\n    }\n    cache 30\n}\n')
NGINX = ('stream {\nmap $ssl_preread_server_name $direct_mtproxy_backend {\n'
         ' default 127.0.0.1:9443;\n}\nserver { proxy_pass $direct_mtproxy_backend; }\n}\n')


class GoogleApprovedRoutes(unittest.TestCase):
    def test_exact_inventory_and_additive_batch(self):
        hosts = approved.inventory()
        self.assertEqual(len(hosts), 39)
        self.assertTrue({'gemini.google', 'gvt2.com', 'crl.pki.goog'} <= set(hosts))
        ip = '93.184.215.14'
        states = dict.fromkeys(hosts, ('PENDING', '1'))
        origins = dict.fromkeys(hosts, ip)
        origins['gvt2.com'] = 'NO_IPV4'
        with patch.object(approved, 'emit'):
            routes, receipt = approved.plan(hosts, states, origins, CORE, NGINX)
        self.assertEqual([host for host, _ in routes], [host for host in hosts if host != 'gvt2.com'])
        self.assertEqual(receipt['eligible'], 38)
        self.assertEqual(receipt['source_sha256']['core'], approved.bulk.sha(CORE))
        self.assertNotEqual(receipt['source_sha256'], receipt['target_sha256'])

    def test_pinned_revision_and_scope_in_db_confirmation(self):
        with patch.object(approved.owner, 'sql') as sql:
            approved.finalize([('gemini.google', '93.184.215.14')], {'gemini.google': ('PENDING', '6')})
        statement = sql.call_args.args[0]
        self.assertIn("('gemini.google','93.184.215.14',6)", statement)
        self.assertIn('revision=d.revision+1', statement)
        self.assertIn('d.revision=v.expected_revision', statement)
        self.assertIn('GOOGLE_555_DB_CAS_LOST', statement)

    def test_reconcile_only_complete_owner_markers_with_the_live_pin(self):
        host = 'gemini.google'
        ip = '93.184.215.14'
        candidates = [host]
        states = {host: ('PENDING', '1')}
        dns = approved.renderer.core_add(CORE, host)
        sni = approved.renderer.nginx_add(NGINX, host, ip)
        self.assertEqual(approved.committed_routes(candidates, states, dns, sni), [(host, ip)])
        self.assertEqual(approved.committed_routes(candidates, {host: ('ACTIVE', '2')}, dns, sni), [])
        with self.assertRaisesRegex(RuntimeError, 'Inconsistent committed owner marker'):
            approved.committed_routes(candidates, states, dns, NGINX)
