import datetime as dt
import contextlib
import io
import json
import importlib.util
import pathlib
import unittest
from unittest.mock import patch, Mock

ROOT=pathlib.Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('de89_audit', ROOT/'scripts/de89-vpn-live-audit.py')
audit=importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)
UID='123e4567-e89b-42d3-a456-426614174000'
OTHER='123e4567-e89b-42d3-a456-426614174001'


class AuditTests(unittest.TestCase):
    def config(self, mode, ids):
        _, port, path=audit.TRANSPORTS[mode]
        return {'inbounds':[{'port':port,'listen':'127.0.0.1','protocol':'vless',
                            'streamSettings':{'network':mode,'security':'none',mode+'Settings':{'path':path}},
                            'settings':{'clients':[{'id':i} for i in ids]}}]}

    def test_expired_and_disabled_are_not_probed(self):
        now=dt.datetime(2026,12,24,tzinfo=dt.timezone.utc)
        self.assertEqual(audit.expected_ids({
            '1': {'enabled':True,'credential':UID,'expiresAt':'2027-01-15T00:00:00Z'},
            '2': {'enabled':True,'credential':OTHER,'expiresAt':'2026-12-24T00:00:00Z'},
            '3': {'enabled':False,'credential':OTHER,'expiresAt':None},
        },now),{UID})

    def test_each_transport_checks_path_port_and_client_ids(self):
        for mode in audit.TRANSPORTS:
            cfg=self.config(mode,[UID,OTHER])
            self.assertEqual(audit.transport_ids(cfg,mode),{UID,OTHER})
            cfg['inbounds'][0]['streamSettings'][mode+'Settings']['path']='/unexpected'
            self.assertIsNone(audit.transport_ids(cfg,mode))
            cfg=self.config(mode,[UID])
            cfg['inbounds'].append(cfg['inbounds'][0])
            self.assertIsNone(audit.transport_ids(cfg,mode))

    def test_xhttp_client_matches_subscription_and_validates_tls(self):
        cfg=audit.client_config('xhttp',UID,45678)
        out=cfg['outbounds'][0]
        self.assertEqual(out['settings']['vnext'][0]['address'],'cdn.servgo.ru')
        self.assertEqual(out['settings']['vnext'][0]['port'],443)
        self.assertEqual(out['streamSettings']['xhttpSettings'],{'path':'/mnebyvpn-vpn/xhttp','host':'cdn.servgo.ru','mode':'stream-one'})
        self.assertEqual(out['streamSettings']['tlsSettings']['alpn'],['h2'])
        self.assertFalse(out['streamSettings']['tlsSettings']['allowInsecure'])
        self.assertEqual(cfg['inbounds'][0]['listen'],'127.0.0.1')

    def test_ws_client_matches_subscription_and_validates_tls(self):
        out=audit.client_config('ws',UID,45678)['outbounds'][0]
        self.assertEqual(out['settings']['vnext'][0]['port'],8443)
        self.assertEqual(out['streamSettings']['wsSettings']['path'],'/mnebyvpn-vpn/ws')
        self.assertFalse(out['streamSettings']['tlsSettings']['allowInsecure'])

    def run_audit(self, state, config, probe=False):
        stdout=io.StringIO()
        with patch.object(audit, 'STATE', Mock(read_text=Mock(return_value=json.dumps(state)))), \
             patch.object(audit, 'CONF', Mock(read_text=Mock(return_value=json.dumps(config)))), \
             patch.object(audit.argparse.ArgumentParser,'parse_args',return_value=Mock(probe=probe)), \
             patch.object(audit,'probe',return_value='pass') as tested, contextlib.redirect_stdout(stdout):
            rc=audit.main()
        return rc,stdout.getvalue(),tested

    def test_audit_no_false_green_missing_or_mismatched_clients(self):
        state={'a':{'enabled':True,'credential':UID,'expiresAt':'2099-01-01T00:00:00Z'}}
        ws=self.config('ws',[UID])
        rc, output, tested=self.run_audit(state,ws)
        self.assertEqual(rc,2)
        self.assertIn('DE89_XHTTP_CONFIG=missing_or_unexpected',output)
        tested.assert_not_called()
        ws['inbounds'] += self.config('xhttp',[OTHER])['inbounds']
        rc, output, tested=self.run_audit(state,ws)
        self.assertEqual(rc,2)
        self.assertIn('DE89_XHTTP_STATE_PARITY=false',output)
        self.assertNotIn(UID,output)
        self.assertNotIn(OTHER,output)

    def test_probes_active_keys_without_logging_them(self):
        state={'a':{'enabled':True,'credential':UID,'expiresAt':'2099-01-01T00:00:00Z'}}
        cfg=self.config('ws',[UID])
        cfg['inbounds']+=self.config('xhttp',[UID])['inbounds']
        rc, output, tested=self.run_audit(state,cfg,probe=True)
        self.assertEqual(rc,0)
        self.assertEqual(tested.call_count,2)
        self.assertIn('DE89_XHTTP_NODE_PUBLIC_PATH_RESULTS={"pass": 1}',output)
        self.assertNotIn(UID,output)


if __name__=='__main__':
    unittest.main()
