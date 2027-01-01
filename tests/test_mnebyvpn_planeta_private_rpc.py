import copy,datetime as dt,hashlib,hmac,importlib.util,io,json,os,pathlib,tempfile,threading,time,types,unittest
from unittest.mock import patch
P=pathlib.Path(__file__).resolve().parents[1]/"scripts/mnebyvpn-vpn-provisioner.py"
spec=importlib.util.spec_from_file_location("node_provisioner",P);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
ID="00000000-0000-4000-8000-0123456789ab"
KEY=b"x"*32
class FakeAgent:
    def __init__(self):
        self.key=KEY;self.lock=threading.RLock();self.calls=[]
    def operation(self,data):
        self.calls.append(("operation",data["op"]));return {"status":"fixture"}
    def inspect_without_sweep(self,id_):
        self.calls.append(("inspect-readonly",id_));return {"revision":0,"enabled":False,"expiresAt":None}
def request(cls,body,source="127.0.0.1",signed=True,path="/v1/provision"):
    raw=json.dumps(body).encode()
    o=cls.__new__(cls);o.path=path;o.client_address=(source,1234);o.rfile=io.BytesIO(raw)
    o.headers={"Content-Length":str(len(raw)),"X-Mnebyvpn-Signature":hmac.new(KEY,raw,hashlib.sha256).hexdigest() if signed else "0"*64}
    replies=[];o._reply=lambda status,payload: replies.append((status,payload))
    o.do_POST();return replies[-1]
class NodePrivateRpcTests(unittest.TestCase):
    def setUp(self):self.a=FakeAgent();m.AGENT=self.a
    def body(self,op="inspect"):return {"op":op,"id":ID,"ts":int(time.time())}
    def test_old_source_original_contract(self):
        with patch.object(m,"private_rpc_writer_authority",return_value=False):
            self.assertEqual(request(m.RequestHandler,self.body(),"10.66.77.2")[0],200)
            self.assertEqual(request(m.RequestHandler,self.body(),"127.0.0.1")[0],403)
            self.assertEqual(request(m.RequestHandler,self.body(),"10.66.77.2",False)[0],401)
            self.assertEqual(self.a.calls,[("operation","inspect")])
    def test_private_signed_inspect_only_and_stale(self):
        self.assertEqual(request(m.PrivateLoopbackRequestHandler,self.body())[0],200)
        self.assertEqual(request(m.PrivateLoopbackRequestHandler,self.body(),signed=False)[0],401)
        self.assertEqual(request(m.PrivateLoopbackRequestHandler,self.body(),source="10.66.77.2")[0],403)
        self.assertEqual(request(m.PrivateLoopbackRequestHandler,{**self.body(),"revision":1})[0],503)
        self.assertEqual(request(m.PrivateLoopbackRequestHandler,{**self.body(),"ts":0})[0],503)
        self.assertEqual(request(m.PrivateLoopbackRequestHandler,self.body("unknown"))[0],403)
        self.assertEqual(self.a.calls,[("inspect-readonly",ID)])
    def test_one_writer_gate(self):
        b=self.body("apply")
        with patch.object(m,"private_rpc_writer_authority",return_value=False):
            self.assertEqual(request(m.PrivateLoopbackRequestHandler,b)[0],503)
            self.assertEqual(request(m.RequestHandler,b,"10.66.77.2")[0],200)
        with patch.object(m,"private_rpc_writer_authority",return_value=True):
            self.assertEqual(request(m.RequestHandler,b,"10.66.77.2")[0],503)
            self.assertEqual(request(m.PrivateLoopbackRequestHandler,b)[0],200)
        self.assertEqual(self.a.calls,[("operation","apply"),("operation","apply")])
    def test_readonly_state_never_sweeps_or_mutates(self):
        a=m.Agent.__new__(m.Agent);a.lock=threading.RLock();a.child=types.SimpleNamespace(poll=lambda:None)
        a.state={ID:{"revision":7,"enabled":True,"expiresAt":(m.utcnow()+dt.timedelta(hours=1)).isoformat(),"credential":"00000000-0000-4000-8000-0123456789ac"}}
        a.reality_public=None;a.sweep=lambda: self.fail("read-only called sweep")
        before=copy.deepcopy(a.state)
        self.assertEqual(a.inspect_without_sweep(ID)["revision"],7)
        self.assertTrue(a.inspect_without_sweep(ID)["enabled"])
        self.assertEqual(a.inspect_without_sweep("00000000-0000-4000-8000-0123456789ad")["revision"],0)
        self.assertEqual(a.state,before)
        a.state[ID]["expiresAt"]=(m.utcnow()-dt.timedelta(seconds=1)).isoformat()
        before=copy.deepcopy(a.state)
        self.assertFalse(a.inspect_without_sweep(ID)["enabled"]);self.assertEqual(a.state,before)
    def test_exact_gate_and_symlink_rejected(self):
        with tempfile.TemporaryDirectory() as td,patch.dict(os.environ,{"MNEBYVPN_PLANETA_RPC_LISTENER":"yes"}):
            p=pathlib.Path(td)/"gate";good={"schemaVersion":1,"authority":"planeta-controller","oldControllerFenced":True,"operatorApproved":True}
            with patch.object(m,"PRIVATE_RPC_GATE",p):
                self.assertFalse(m.private_rpc_writer_authority())
                p.write_text(json.dumps(good));p.chmod(0o600)
                real=os.fstat
                def owned(fd):
                    s=real(fd);return types.SimpleNamespace(st_mode=s.st_mode,st_uid=0,st_size=s.st_size)
                with patch.object(m.os,"fstat",side_effect=owned):
                    self.assertTrue(m.private_rpc_writer_authority())
                    p.write_text("{}")
                    with self.assertRaises(RuntimeError):m.private_rpc_writer_authority()
                p.unlink();p.symlink_to("/etc/passwd")
                with self.assertRaises(OSError):m.private_rpc_writer_authority()
if __name__=="__main__":unittest.main()
