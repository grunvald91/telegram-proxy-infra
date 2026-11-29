import sys
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import google_flow_route_audit as audit


class GoogleFlowCoverageTest(unittest.TestCase):
    def test_core_exact_suffix_and_suffix_boundary(self):
        source = '''
          template IN A . {
            match (?i)^flow[.]google[.]$
            match (?i)^(?:[a-z0-9-]+[.])*(?:google[.]com)[.]$
            answer "{{ .Name }} 30 IN A 188.120.254.223"
          }
        '''
        names = ('flow.google', 'flow.google.com', 'notgoogle.com', 'labs.google')
        self.assertEqual(audit.core_coverage(source, names), dict(zip(
            names, ('exact', 'suffix', 'missing', 'missing'))))
        self.assertEqual(audit.core_coverage(source + 'import live.conf\n', ['labs.google']),
                         {'labs.google': 'unverified'})

    def test_personal_wildcard_excludes_apex(self):
        rules = '["flow.google", "*.google.com"]'
        names = ('flow.google', 'flow.google.com', 'google.com', 'notgoogle.com')
        self.assertEqual(audit.personal_coverage(rules, names), dict(zip(
            names, ('exact', 'suffix', 'missing', 'missing'))))

    def test_sni_masks_and_nonempty_default(self):
        source = '''
          map $ssl_preread_server_name $fi_upstream {
            hostnames;
            default transit;
            flow.google\t188.120.254.223:443;
            .google.com $ssl_preread_server_name:443;
          }
        '''
        names = ('flow.google', 'google.com', 'flow.google.com', 'labs.google')
        self.assertEqual(audit.sni_coverage(source, names, {'$fi_upstream'}), dict(zip(
            names, ('exact', 'suffix', 'suffix', 'unverified'))))
        self.assertEqual(audit.sni_coverage(source, names, {'$unrelated'}),
                         dict.fromkeys(names, 'unverified'))

    def test_dns_requires_one_expected_address_and_empty_hints(self):
        replies = [(0, 1, [audit.RU]), (0, 1, []), (0, 0, []), TimeoutError(), (3, 0, [])]
        with patch.object(audit, 'wire_query', side_effect=replies) as query:
            result = audit.dns_probe('flow.google', (audit.RU, 853, 'dns.mnebyvpn.site'), {audit.RU})
        self.assertEqual(result, {'A': 'routed', 'AAAA': 'other_answer', 'CNAME': 'empty',
                                  'HTTPS': 'unverified', 'SVCB': 'rcode_3'})
        self.assertEqual([call.args[1] for call in query.call_args_list], [1, 28, 5, 65, 64])
        with patch.object(audit, 'wire_query', return_value=(0, 1, [audit.FI])):
            self.assertEqual(audit.dns_probe('flow.google', (), {audit.RU})['A'], 'other_answer')

    def test_sources_extract_public_hosts_without_script_contents(self):
        parser = audit.GoogleSources()
        parser.feed('''<script>private.google.com</script><a href="https://labs.google/fx">Flow</a>
                    Route *.googleusercontent.com, pki.google.com and notgoogle.com.''')
        self.assertEqual(parser.hosts, {'labs.google', '*.googleusercontent.com', 'pki.google.com'})

    def test_missing_snapshots_remain_unverified(self):
        with tempfile.TemporaryDirectory() as folder:
            result = audit.coverage(Path(folder), ['flow.google'])
        self.assertEqual(set(result), set(audit.SNAPSHOTS))
        self.assertTrue(all(row == {'flow.google': 'unverified'} for row in result.values()))
