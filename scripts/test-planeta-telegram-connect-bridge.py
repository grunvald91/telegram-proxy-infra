#!/usr/bin/env python3
import base64,importlib.util,ipaddress,socket,threading,unittest,pathlib
path=pathlib.Path(__file__).with_name('planeta-telegram-connect-bridge.py')
spec=importlib.util.spec_from_file_location('bridge',path);b=importlib.util.module_from_spec(spec);spec.loader.exec_module(b)
AUTH=b'Basic '+base64.b64encode(b'planeta:'+b'1'*64)
def header(target=b'api.telegram.org:443',auth=AUTH):
    return b'CONNECT '+target+b' HTTP/1.1\r\nHost: '+target+b'\r\nProxy-Authorization: '+auth+b'\r\n\r\n'
class Contract(unittest.TestCase):
    def test_exact(self):b.authenticate(header(),AUTH)
    def test_other_host(self):
        for t in (b'example.com:443',b'api.telegram.org:80',b'api.telegram.org.evil:443',b'127.0.0.1:443'):
            with self.assertRaises(b.Refused):b.authenticate(header(t),AUTH)
    def test_auth_rejected(self):
        for h in (header(auth=b'Basic garbage'),header().replace(b'Proxy-Authorization:',b'Wrong:'),header()[:-2]+b'Proxy-Authorization: '+AUTH+b'\r\n\r\n',b'GET http://api.telegram.org/ HTTP/1.1\r\n\r\n'):
            with self.assertRaises(b.Refused):b.authenticate(h,AUTH)
    def test_real_local_connect(self):
        events=[]
        ls=socket.socket();ls.bind(('127.0.0.1',0));ls.listen(1);ls.settimeout(5)
        def fake():
            c,_=ls.accept()
            with c:
                c.settimeout(5)
                events.append(b.read_exact(c,3))
                c.sendall(b'\x05\x00')
                events.append(b.read_exact(c,5+len(b.HOST)+2))
                c.sendall(b'\x05\x00\x00\x01'+b'\x7f\x00\x00\x01\x00\x00')
                c.sendall(b.read_exact(c,4))
        worker=threading.Thread(target=fake,daemon=True);worker.start()
        with b.Server(('127.0.0.1',0),b.Handler) as srv:
            srv.expected=AUTH;srv.allowed=ipaddress.IPv4Network('127.0.0.1/32');srv.socks_port=ls.getsockname()[1]
            thread=threading.Thread(target=srv.serve_forever,daemon=True);thread.start()
            with socket.create_connection(srv.server_address,timeout=5) as c:
                c.sendall(header(b'example.com:443'));self.assertIn(b'403',c.recv(128))
            with socket.create_connection(srv.server_address,timeout=5) as c:
                c.sendall(header());self.assertEqual(b.read_exact(c,len(b'HTTP/1.1 200 Connection Established\r\n\r\n')),b'HTTP/1.1 200 Connection Established\r\n\r\n')
                c.sendall(b'test');self.assertEqual(b.read_exact(c,4),b'test')
            srv.shutdown()
        worker.join(5);ls.close();self.assertEqual(events,[b'\x05\x01\x00',b'\x05\x01\x00\x03'+bytes([len(b.HOST)])+b.HOST+b'\x01\xbb'])
if __name__=='__main__':unittest.main()
