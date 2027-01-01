#!/usr/bin/env python3
"""Authenticated narrowly scoped HTTP CONNECT -> local SOCKS5 Telegram Bot API relay.
Bind only loopback or an explicitly approved private Docker bridge address and
source subnet. Does not proxy arbitrary websites, plaintext HTTP, or other ports.
No logs containing authorization headers, tokens or traffic.
"""
import argparse,base64,hmac,ipaddress,os,re,select,socket,socketserver,stat,threading
from pathlib import Path
HOST=b'api.telegram.org'
TARGET=b'api.telegram.org:443'
MAX_HEADER=8192
class Refused(Exception): pass
def read_exact(s,n):
    b=b''
    while len(b)<n:
        c=s.recv(n-len(b))
        if not c: raise Refused()
        b+=c
    return b
def authenticate(header,expected):
    if len(header)>MAX_HEADER or not header.endswith(b'\r\n\r\n'):
        raise Refused()
    lines=header[:-4].split(b'\r\n')
    if lines[0] not in (b'CONNECT '+TARGET+b' HTTP/1.1',b'CONNECT '+TARGET+b' HTTP/1.0'):
        raise Refused()
    auth=[]
    for line in lines[1:]:
        name,sep,value=line.partition(b':')
        if not sep or not re.fullmatch(rb'[A-Za-z0-9-]+',name): raise Refused()
        if name.lower()==b'proxy-authorization': auth.append(value.strip())
    if len(auth)!=1 or not hmac.compare_digest(auth[0],expected): raise Refused()
def socks_connect(port):
    s=socket.create_connection(('127.0.0.1',port),timeout=10)
    try:
        s.sendall(b'\x05\x01\x00')
        if read_exact(s,2)!=b'\x05\x00': raise Refused()
        s.sendall(b'\x05\x01\x00\x03'+bytes([len(HOST)])+HOST+b'\x01\xbb')
        reply=read_exact(s,4)
        if reply[:3]!=b'\x05\x00\x00': raise Refused()
        length={1:4,4:16}.get(reply[3])
        if reply[3]==3:length=read_exact(s,1)[0]
        if length is None: raise Refused()
        read_exact(s,length+2)
        return s
    except BaseException:
        s.close();raise
def relay(a,b):
    a.settimeout(15);b.settimeout(15)
    peers={a:b,b:a}
    while peers:
        ready,_,_=select.select(list(peers),[],[],120)
        if not ready:break
        for src in ready:
            dst=peers[src]; data=src.recv(65536)
            if data:dst.sendall(data)
            else:
                try:dst.shutdown(socket.SHUT_WR)
                except OSError:pass
                peers.pop(src,None)
class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        client=self.request; up=None; established=False
        client.settimeout(10)
        try:
            if ipaddress.ip_address(self.client_address[0]) not in self.server.allowed: raise Refused()
            header=b''
            while not header.endswith(b'\r\n\r\n'):
                # Bytewise until end-of-header: do not consume early TLS payload.
                if len(header)>=MAX_HEADER: raise Refused()
                b=client.recv(1)
                if not b:raise Refused()
                header+=b
            authenticate(header,self.server.expected)
            up=socks_connect(self.server.socks_port)
            client.sendall(b'HTTP/1.1 200 Connection Established\r\n\r\n')
            established=True
            relay(client,up)
        except (Refused,OSError,ValueError):
            if not established:
                try:client.sendall(b'HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n')
                except OSError:pass
        finally:
            if up is not None:up.close()
class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address=True
    daemon_threads=True
    request_queue_size=32
    limit=threading.BoundedSemaphore(32)
    def process_request(self,request,address):
        if not self.limit.acquire(False): self.shutdown_request(request);return
        try:super().process_request(request,address)
        except BaseException:self.limit.release();raise
    def process_request_thread(self,request,address):
        try:super().process_request_thread(request,address)
        finally:self.limit.release()
    def handle_error(self,*args):pass
def main():
    p=argparse.ArgumentParser()
    p.add_argument('--bind',default='127.0.0.1')
    p.add_argument('--port',default=8891,type=int)
    p.add_argument('--allowed-source',default='127.0.0.1/32')
    p.add_argument('--socks-port',default=1089,type=int)
    p.add_argument('--credential-file',required=True,type=Path)
    a=p.parse_args()
    addr=ipaddress.IPv4Address(a.bind)
    allowed=ipaddress.IPv4Network(a.allowed_source,strict=True)
    if not (addr.is_loopback or (addr in ipaddress.IPv4Network('10.0.0.0/8') or addr in ipaddress.IPv4Network('172.16.0.0/12') or addr in ipaddress.IPv4Network('192.168.0.0/16'))):raise SystemExit(2)
    if addr not in allowed or allowed.prefixlen<24 or addr.is_loopback!=allowed.network_address.is_loopback:raise SystemExit(2)
    if not 1024<=a.port<=65535 or not 1024<=a.socks_port<=65535:raise SystemExit(2)
    fd=os.open(a.credential_file,os.O_RDONLY|os.O_NOFOLLOW)
    with os.fdopen(fd,'rb') as f:
        s=os.fstat(f.fileno())
        if not stat.S_ISREG(s.st_mode) or s.st_uid!=os.geteuid() or s.st_mode&0o077:raise SystemExit(2)
        secret=f.read(256).strip()
    if not re.fullmatch(rb'planeta:[a-f0-9]{64}',secret):raise SystemExit(2)
    with Server((a.bind,a.port),Handler) as srv:
        srv.allowed=allowed;srv.socks_port=a.socks_port
        srv.expected=b'Basic '+base64.b64encode(secret)
        srv.serve_forever(poll_interval=.5)
if __name__=='__main__':main()
