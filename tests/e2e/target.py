from http.server import *
class H(BaseHTTPRequestHandler):
    def log_message(s,*a): pass
    def do_GET(s):
        b=("seen:%s hdr=%s"%(s.path,s.headers.get("X-Rule",""))).encode()
        if "pw=secret" in s.path: b=b"WELCOME"
        s.send_response(200); s.send_header("Content-Length",str(len(b))); s.send_header("Content-Type","text/plain"); s.end_headers(); s.wfile.write(b)
import ssl, subprocess, tempfile, os, threading
d=tempfile.mkdtemp(); c,k=os.path.join(d,"c.pem"),os.path.join(d,"k.pem")
subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-keyout",k,"-out",c,"-days","2","-subj","/CN=localhost"],check=True,capture_output=True)
hs=ThreadingHTTPServer(("127.0.0.1",18443),H); x=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); x.load_cert_chain(c,k); hs.socket=x.wrap_socket(hs.socket,server_side=True)
threading.Thread(target=hs.serve_forever,daemon=True).start()
ThreadingHTTPServer(("127.0.0.1",18099),H).serve_forever()
