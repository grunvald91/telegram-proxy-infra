import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch, call

spec=importlib.util.spec_from_file_location('by_apply',Path(__file__).with_name('by-policy-apply.py'))
p=importlib.util.module_from_spec(spec)
spec.loader.exec_module(p)


class RolloutReview(unittest.TestCase):
    def setUp(self):
        stack=self.enterContext
        self.work=Path(stack(tempfile.TemporaryDirectory()))
        stack(patch.object(p,'ROOT',self.work))
        stack(patch.object(p,'DROP',self.work/'drop'))
        stack(patch.object(p.os,'fchown'))
        stack(patch.object(p.grp,'getgrnam',return_value=type('Group',(),{'gr_gid':0})()))
        self.command=stack(patch.object(p,'run'))
        self.digest='1'*64
        (self.work/'transaction.json').write_text(json.dumps({'digest':self.digest,'previous':b'prior'.hex()}))
        p.DROP.write_bytes(p.candidate_env(self.digest))
        (self.work/'original-grants.json').write_bytes(b'owner')
        (self.work/'synthetic.json').write_bytes(b'test-plus-owner')
        (self.work/'grants.json').write_bytes(b'test-plus-owner')

    def test_second_rollback_restarts_when_first_restart_failed(self):
        self.command.side_effect=[None,RuntimeError('restart failed')]
        with self.assertRaises(RuntimeError):
            p.rollback(self.work)
        self.assertEqual(p.DROP.read_bytes(),b'prior')
        self.assertTrue((self.work/'recovery-pending').exists())
        self.command.reset_mock()
        self.command.side_effect=None
        p.rollback(self.work)
        self.command.assert_has_calls([call('systemctl','daemon-reload'),call('systemctl','restart',p.UNIT),call('systemctl','is-active','--quiet',p.UNIT)])
        self.assertEqual((self.work/'grants.json').read_bytes(),b'owner')
        self.assertTrue((self.work/'restored').exists())

    def test_rollback_cannot_overwrite_committed_configuration(self):
        p.accept_transaction(self.work,self.digest,0)
        p.rollback(self.work)
        self.assertEqual(p.DROP.read_bytes(),p.candidate_env(self.digest))
        self.assertEqual((self.work/'grants.json').read_bytes(),b'owner')
        self.command.assert_not_called()

    def test_late_acceptance_cannot_resurrect_a_rollback(self):
        p.rollback(self.work)
        with self.assertRaisesRegex(ValueError,'ALREADY_ROLLED_BACK'):
            p.accept_transaction(self.work,self.digest,0)
        self.assertFalse((self.work/'accepted').exists())

    def test_does_not_restore_stale_copy_over_new_grants(self):
        access=self.work/'grants.json'
        access.write_bytes(b'new-owner-state')
        with self.assertRaisesRegex(ValueError,'GRANT_RESTORE_REFUSED_DRIFT'):
            p.accept_transaction(self.work,self.digest,0)
        self.assertEqual(access.read_bytes(),b'new-owner-state')
        self.assertFalse((self.work/'accepted').exists())

    def test_replaying_same_policy_never_restarts_existing_service_on_rollback(self):
        (self.work/'transaction.json').write_text(json.dumps({'digest':self.digest,'previous':p.DROP.read_bytes().hex()}))
        p.rollback(self.work)
        self.command.assert_not_called()
        self.assertEqual(p.DROP.read_bytes(),p.candidate_env(self.digest))


class PaidPolicyReview(unittest.TestCase):
    def setUp(self):
        stack=self.enterContext
        self.work=Path(stack(tempfile.TemporaryDirectory()))
        stack(patch.object(p,'PAID_ROOT',self.work))
        stack(patch.object(p,'PAID_DROP',self.work/'paid-drop'))
        stack(patch.object(p.os,'fchown'))
        self.command=stack(patch.object(p,'run'))
        self.before='2'*64
        self.after='3'*64
        self.current=stack(patch.object(p,'paid_current',return_value=(b'prior',self.before)))
        (self.work/'paid-transaction.json').write_text(json.dumps({
            'digest':self.after,'before_digest':self.before,'previous':b'prior-drop'.hex()}))
        p.PAID_DROP.write_bytes(p.paid_env(self.after))

    def test_owner_current_does_not_hide_paid_drift(self):
        digest=p.hashlib.sha256(b'["a.test","b.test"]\n').hexdigest()
        self.current.return_value=(b'["a.test"]',self.before)
        with patch.object(p,'current_policy',return_value=(b'["b.test","a.test","a.test"]',self.after)), \
                patch.object(p.sys,'argv',['adapter','check-owner',digest]):
            p.main()
            self.current.assert_not_called()
            p.sys.argv[1]='verify-by'
            with self.assertRaises(SystemExit) as result:
                p.main()
            self.assertEqual(result.exception.code,3)
            self.current.return_value=(b'["a.test","b.test"]',self.after)
            p.main()
        self.command.assert_not_called()

    def test_paid_apply_is_independent_and_idempotent(self):
        raw=json.dumps(['host%d.test'%i for i in range(500)]).encode()
        self.current.side_effect=[(b'["old.test"]',self.before)]+[(raw,self.after)]*3
        with patch('builtins.print'), patch.object(p.source,'decode_snapshot',return_value=(raw,self.after,500)), \
                patch.object(p,'paid_denial') as denial, \
                patch.object(p,'current_policy',side_effect=AssertionError('owner read')), \
                patch.object(Path,'stat',autospec=True,side_effect=self.root_stat):
            p.paid_apply(self.work,b'snapshot',self.after)
            self.assertTrue((self.work/'paid-accepted').exists())
            denial.assert_called_once()
            self.command.assert_any_call('systemctl','restart',p.PAID_UNIT)
            self.command.reset_mock()
            p.paid_apply(self.work,b'snapshot',self.after)
            self.command.assert_not_called()

    original_stat=staticmethod(Path.stat)

    def root_stat(self,path,*args,**kwargs):
        meta=self.original_stat(path,*args,**kwargs)
        if path==self.work:
            return p.os.stat_result((*meta[:4],0,*meta[5:]))
        return meta

    def test_paid_rollback_restores_only_paid_policy(self):
        p.paid_rollback(self.work)
        self.assertEqual(p.PAID_DROP.read_bytes(),b'prior-drop')
        self.assertTrue((self.work/'paid-restored').exists())
        self.command.assert_has_calls([call('systemctl','daemon-reload'),call('systemctl','restart',p.PAID_UNIT)])
        self.assertFalse((self.work/'original-grants.json').exists())

    def test_paid_rollback_never_overwrites_newer_policy(self):
        p.PAID_DROP.write_bytes(b'newer-policy')
        with self.assertRaisesRegex(ValueError,'refused_drift'):
            p.paid_rollback(self.work)
        self.command.assert_not_called()

    def test_paid_rollback_retries_failed_restart(self):
        self.command.side_effect=[None,RuntimeError('restart failed')]
        with self.assertRaises(RuntimeError):p.paid_rollback(self.work)
        self.assertTrue((self.work/'paid-recovery-pending').exists())
        self.command.reset_mock()
        self.command.side_effect=None
        p.paid_rollback(self.work)
        self.command.assert_has_calls([call('systemctl','daemon-reload'),call('systemctl','restart',p.PAID_UNIT)])

    def test_paid_rollback_respects_commit(self):
        (self.work/'paid-accepted').touch()
        p.paid_rollback(self.work)
        self.assertEqual(p.PAID_DROP.read_bytes(),p.paid_env(self.after))
        self.command.assert_not_called()


if __name__=='__main__':
    unittest.main()
