"""Actual TCP/HTTP integration with an ephemeral local backend, no Internet targets."""
import threading,socket,time,json
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
import pytest,httpx,uvicorn
from app.main import create_apps,Config

def test_live_proxy_and_demo_models(tmp_path):
    class Backend(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200);self.send_header('Content-Type','application/json');self.end_headers()
            self.wfile.write(json.dumps({'path':self.path,'cookie':self.headers.get('Cookie')}).encode())
        def log_message(self,*args):pass
    backend=ThreadingHTTPServer(('127.0.0.1',0),Backend)
    bt=threading.Thread(target=backend.serve_forever,daemon=True);bt.start()
    proxy,admin=create_apps(Config(upstream=f'http://127.0.0.1:{backend.server_port}',mode='enforce',token='k'*40,db=str(tmp_path/'live.db'),models='models'))
    sock=socket.socket();sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
    server=uvicorn.Server(uvicorn.Config(proxy,access_log=False,log_level='error'))
    t=threading.Thread(target=lambda:server.run(sockets=[sock]),daemon=True);t.start()
    try:
        for _ in range(100):
            if server.started:break
            time.sleep(.03)
        assert server.started
        base=f'http://127.0.0.1:{port}'
        with httpx.Client(trust_env=False) as c:
            r=c.get(base+'/rest/products/search?q=apple',headers={'Cookie':'visitor=one'})
            assert r.status_code==200 and r.json()['cookie']=='visitor=one'
            assert r.headers['X-WAF-Request-ID']
            r=c.get(base+'/rest/products/search?q=banana')
            assert r.json()['cookie'] is None
            assert c.get(base+'/?q=apple%27%29%29%20OR%201%3D1--').status_code==403
            assert c.get(base+'/?q=HTML%20%3Cscript%3E%20tag%20tutorial').status_code==200
    finally:
        server.should_exit=True;t.join(timeout=10);backend.shutdown();backend.server_close();sock.close()
