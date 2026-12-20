import http.client
import json
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

TMP = tempfile.mkdtemp()
os.environ["TOLLGATE_HOME"] = TMP
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import suite as tollgate  # noqa: E402


class Upstream(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _reply(self, body=b""):
        out = ("echo:%s:%s:%s" % (self.command, self.path, self.headers.get("X-Test", ""))).encode() + body
        if self.path.startswith("/login") and b"pw=secret" in body:
            out = b"WELCOME"
        self.send_response(200)
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def do_GET(self):
        if self.path == "/redir":
            self.send_response(302)
            self.send_header("Location", "/final")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self._reply()

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        self._reply(self.rfile.read(n))


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.up = HTTPServer(("127.0.0.1", 0), Upstream)
        threading.Thread(target=cls.up.serve_forever, daemon=True).start()
        cls.up_port = cls.up.server_address[1]
        cls.proxy, cls.ui = tollgate.start("127.0.0.1", 0, 0)
        cls.pp = cls.proxy.port
        cls.ui_port = cls.ui.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.up.shutdown()
        cls.up.server_close()
        cls.proxy.close()
        cls.ui.shutdown()
        cls.ui.server_close()

    def api(self, path, body=None):
        c = http.client.HTTPConnection("127.0.0.1", self.ui_port)
        try:
            if body is None:
                c.request("GET", path)
            else:
                c.request("POST", path, json.dumps(body), {"X-Tollgate": "1", "Content-Type": "application/json"})
            r = c.getresponse()
            data = r.read()
            return r.status, json.loads(data) if data[:1] in (b"{", b"[") else data
        finally:
            c.close()

    def via_proxy(self, method, path, body=None, headers=None):
        c = http.client.HTTPConnection("127.0.0.1", self.pp, timeout=15)
        try:
            c.request(method, "http://127.0.0.1:%d%s" % (self.up_port, path), body, headers or {})
            r = c.getresponse()
            return r.status, r.read()
        finally:
            c.close()


class TestProxy(Base):
    def test_forward_and_history(self):
        st, body = self.via_proxy("GET", "/hello?a=1", headers={"X-Test": "yes"})
        self.assertEqual(st, 200)
        self.assertEqual(body, b"echo:GET:/hello?a=1:yes")
        _, flows = self.api("/api/flows")
        f = [x for x in flows if x["path"] == "/hello?a=1"][-1]
        self.assertEqual(f["status"], 200)
        _, d = self.api("/api/flow/%d" % f["id"])
        self.assertTrue(d["req"].startswith("GET /hello?a=1 HTTP/1.1"))  # origin-form
        self.assertIn("echo:GET", d["body"])

    def test_post_body(self):
        st, body = self.via_proxy("POST", "/p", "x=1", {"Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual(body, b"echo:POST:/p:x=1")

    def test_intercept_edit_forward_and_drop(self):
        self.api("/api/settings", {"intercept": True})
        out = {}

        def go():
            out["r"] = self.via_proxy("GET", "/held", headers={"X-Test": "orig"})
        t = threading.Thread(target=go)
        t.start()
        for _ in range(50):
            _, items = self.api("/api/intercept")
            if items:
                break
            time.sleep(0.1)
        self.assertEqual(len(items), 1)
        raw = items[0]["raw"].replace("X-Test: orig", "X-Test: edited").replace("/held", "/edited")
        self.api("/api/intercept/%s" % items[0]["id"], {"action": "forward", "raw": raw, "enc": items[0]["enc"]})
        t.join(10)
        self.assertEqual(out["r"][1], b"echo:GET:/edited:edited")
        _, flows = self.api("/api/flows")
        self.assertTrue(any(f["path"] == "/edited" and f["edited"] for f in flows))  # history reflects the edit
        # drop
        out.clear()
        t = threading.Thread(target=lambda: out.update(r=self._try_drop()))
        t.start()
        for _ in range(50):
            _, items = self.api("/api/intercept")
            if items:
                break
            time.sleep(0.1)
        self.api("/api/intercept/%s" % items[0]["id"], {"action": "drop"})
        t.join(10)
        self.assertEqual(out["r"], "dropped")
        self.api("/api/settings", {"intercept": False})

    def _try_drop(self):
        try:
            self.via_proxy("GET", "/drop")
            return "got response"
        except (http.client.HTTPException, OSError):
            return "dropped"

    def test_response_interception_edit(self):
        self.api("/api/settings", {"intercept": True, "intercept_resp": True})
        out = {}
        t = threading.Thread(target=lambda: out.update(r=self.via_proxy("GET", "/resp?z=1")))
        t.start()

        def wait_item(kind):
            for _ in range(60):
                _, items = self.api("/api/intercept")
                for i in items:
                    if i["kind"] == kind:
                        return i
                time.sleep(0.1)
            self.fail("no %s held" % kind)
        rq = wait_item("req")
        self.api("/api/intercept/%s" % rq["id"], {"action": "forward", "raw": rq["raw"], "enc": rq["enc"]})
        rs = wait_item("res")
        self.assertTrue(rs["id"].endswith("r"))
        self.assertIn("echo:GET:/resp?z=1", rs["raw"])
        self.api("/api/intercept/%s" % rs["id"], {"action": "forward", "enc": rs["enc"],
                                                  "raw": rs["raw"].replace("echo:GET", "TAMPERED:GET")})
        t.join(10)
        self.assertEqual(out["r"][1], b"TAMPERED:GET:/resp?z=1:")
        self.api("/api/settings", {"intercept": False, "intercept_resp": False})

    def test_skip_static_not_held(self):
        self.api("/api/settings", {"intercept": True, "skip_static": True})
        st, body = self.via_proxy("GET", "/app.css")  # would hang if held
        self.assertEqual(st, 200)
        self.api("/api/settings", {"intercept": False})

    def test_scope_limits_intercept(self):
        self.api("/api/settings", {"intercept": True, "scope": ["nomatch\\.invalid"]})
        st, body = self.via_proxy("GET", "/free")  # out of scope: not held
        self.assertEqual(st, 200)
        self.api("/api/settings", {"intercept": False, "scope": []})

    def test_match_replace(self):
        self.api("/api/settings", {"rules": [{"enabled": True, "where": "request", "match": "X-Test: a", "replace": "X-Test: b"}]})
        _, body = self.via_proxy("GET", "/m", headers={"X-Test": "a"})
        self.assertEqual(body, b"echo:GET:/m:b")
        self.api("/api/settings", {"rules": []})

    def test_bad_upstream_502(self):
        c = http.client.HTTPConnection("127.0.0.1", self.pp, timeout=15)
        try:
            c.request("GET", "http://127.0.0.1:%d/" % free_port())
            self.assertEqual(c.getresponse().status, 502)
        finally:
            c.close()


class TestHttps(Base):
    def test_mitm_decrypts_https(self):
        if not tollgate.STATE.ca.available:
            self.skipTest("no openssl")
        # https upstream with its own self-signed cert
        crt, key = os.path.join(TMP, "up.pem"), os.path.join(TMP, "up.key")
        subprocess.run([tollgate.STATE.ca.openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", crt,
                        "-days", "2", "-subj", "/CN=localhost"], check=True, capture_output=True)
        srv = HTTPServer(("127.0.0.1", 0), Upstream)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(crt, key)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        cctx = ssl.create_default_context(cafile=tollgate.STATE.ca.ca_pem)  # trust only Tollgate CA
        c = http.client.HTTPConnection("127.0.0.1", self.pp, timeout=15)
        try:
            c.set_tunnel("localhost", srv.server_address[1])
            c.connect()  # sends CONNECT to the proxy
            c.sock = cctx.wrap_socket(c.sock, server_hostname="localhost")  # TLS handshake with Tollgate's forged cert
            c.request("GET", "/secure", headers={"X-Test": "tls"})
            r = c.getresponse()
            self.assertEqual(r.read(), b"echo:GET:/secure:tls")
        finally:
            c.close()
            srv.shutdown()
            srv.server_close()
        _, flows = self.api("/api/flows")
        self.assertTrue(any(f["scheme"] == "https" and f["path"] == "/secure" for f in flows))


class TestTools(Base):
    def test_repeater(self):
        st, r = self.api("/api/repeater/send", {"host": "127.0.0.1", "port": self.up_port, "tls": False,
                                                 "raw": "GET /rep HTTP/1.1\nHost: x\nX-Test: r\n\n"})
        self.assertEqual(r["status"], 200)
        self.assertEqual(r["body"], "echo:GET:/rep:r")

    def test_repeater_fixes_content_length(self):
        _, r = self.api("/api/repeater/send", {"host": "127.0.0.1", "port": self.up_port, "tls": False,
                                               "raw": "POST /x HTTP/1.1\nHost: x\nContent-Length: 1\n\nabcdef"})
        self.assertTrue(r["body"].endswith("abcdef"))

    def _run_intruder(self, attack, sets, tmpl):
        st, j = self.api("/api/intruder/start", {"host": "127.0.0.1", "port": self.up_port, "tls": False,
                                                 "raw": tmpl, "attack": attack, "sets": sets, "threads": 4})
        self.assertEqual(st, 200, j)
        for _ in range(100):
            _, r = self.api("/api/intruder/%d" % j["id"])
            if not r["running"]:
                return r
            time.sleep(0.1)
        self.fail("intruder timeout")

    def test_intruder_sniper(self):
        tmpl = "POST /login HTTP/1.1\nHost: x\n\nu=§a§&pw=§b§"
        r = self._run_intruder("sniper", [["secret", "nope"]], tmpl)
        self.assertEqual(r["total"], 4)
        self.assertEqual(len(r["results"]), 4)

    def test_intruder_cluster_bomb_finds_password(self):
        tmpl = "POST /login HTTP/1.1\nHost: x\n\nu=§a§&pw=§b§"
        r = self._run_intruder("cluster_bomb", [["admin", "root"], ["wrong", "secret", "x"]], tmpl)
        self.assertEqual(r["total"], 6)
        hits = [x for x in r["results"] if x["length"] == len("WELCOME")]
        self.assertEqual(sorted(h["payload"] for h in hits), ["admin | secret", "root | secret"])

    def test_intruder_pitchfork_and_ram(self):
        tmpl = "GET /§a§/§b§ HTTP/1.1\nHost: x\n\n"
        r = self._run_intruder("pitchfork", [["1", "2", "3"], ["a", "b"]], tmpl)
        self.assertEqual(r["total"], 2)
        r = self._run_intruder("battering_ram", [["z"]], tmpl)
        self.assertEqual(r["results"][0]["status"], 200)

    def test_intruder_cooldown(self):
        tmpl = "GET /\u00a7a\u00a7 HTTP/1.1\nHost: x\n\n"
        t0 = time.time()
        st, j = self.api("/api/intruder/start", {"host": "127.0.0.1", "port": self.up_port, "tls": False, "raw": tmpl,
                                                 "attack": "sniper", "sets": [["1", "2", "3", "4"]], "threads": 1, "delay": 150})
        self.assertEqual(st, 200)
        while self.api("/api/intruder/%d" % j["id"])[1]["running"]:
            time.sleep(0.05)
        self.assertGreaterEqual(time.time() - t0, 0.5)  # 4 requests x 150ms on one thread

    def test_intruder_grep(self):
        tmpl = "POST /login HTTP/1.1\nHost: x\n\nu=a&pw=\u00a7b\u00a7"
        st, j = self.api("/api/intruder/start", {"host": "127.0.0.1", "port": self.up_port, "tls": False, "raw": tmpl,
                                                 "attack": "sniper", "sets": [["secret", "nope"]], "grep": ["welcome"]})
        while self.api("/api/intruder/%d" % j["id"])[1]["running"]:
            time.sleep(0.05)
        _, r = self.api("/api/intruder/%d" % j["id"])
        g = {x["payload"]: x["grep"] for x in r["results"]}
        self.assertEqual(g, {"secret": "welcome", "nope": ""})
        _, one = self.api("/api/intruder/%d/1" % j["id"])
        self.assertIn("pw=secret", one["req"])

    def test_browser_launch_through_proxy(self):
        _, s = self.api("/api/settings")
        if not s["browser"]:
            self.skipTest("no chromium")
        os.environ["TOLLGATE_BROWSER_HEADLESS"] = "1"
        st, r = self.api("/api/browser/open", {"url": "127.0.0.1:%d/from-browser" % self.up_port})
        self.assertEqual(st, 200, r)
        for _ in range(100):
            _, flows = self.api("/api/flows")
            if any(f["path"] == "/from-browser" for f in flows):
                break
            time.sleep(0.2)
        else:
            self.fail("browser traffic never reached the proxy")
        for p in tollgate.BROWSER_PROCS:
            p.kill()
            p.wait(timeout=5)

    def test_intruder_validation(self):
        st, j = self.api("/api/intruder/start", {"host": "h", "port": 1, "raw": "GET / HTTP/1.1\n\n",
                                                 "attack": "sniper", "sets": [["a"]]})
        self.assertEqual(st, 400)
        with self.assertRaises(ValueError):
            list(tollgate.intruder_requests("a§b", "sniper", [["x"]]))

    def test_decoder_roundtrips(self):
        for op, inp, out in [("url_encode", "a b&c", "a%20b%26c"), ("base64_encode", "hi", "aGk="),
                             ("base64_decode", "aGk", "hi"), ("hex_encode", "hi", "6869"), ("hex_decode", "68 69", "hi"),
                             ("html_encode", "<a>", "&lt;a&gt;"), ("md5", "a", "0cc175b9c0f1b6a831c399e269772661"),
                             ("url_decode", "a%20b", "a b")]:
            _, r = self.api("/api/decode", {"op": op, "text": inp})
            self.assertEqual(r["result"], out, op)

    def test_decoder_error(self):
        st, r = self.api("/api/decode", {"op": "hex_decode", "text": "zz"})
        self.assertEqual(st, 400)

    def test_comparer(self):
        _, r = self.api("/api/compare", {"a": "the quick fox", "b": "the slow fox", "mode": "words"})
        self.assertIn(["del", "quick"], r["a"])
        self.assertIn(["ins", "slow"], r["b"])

    def test_api_guards(self):
        c = http.client.HTTPConnection("127.0.0.1", self.ui_port)
        try:
            c.request("POST", "/api/settings", "{}", {"Content-Type": "application/json"})  # no X-Tollgate
            self.assertEqual(c.getresponse().status, 403)
        finally:
            c.close()
        c = http.client.HTTPConnection("127.0.0.1", self.ui_port)
        try:
            c.request("GET", "/api/flows", headers={"Host": "evil.example"})  # DNS rebinding
            self.assertEqual(c.getresponse().status, 403)
        finally:
            c.close()

    def test_ui_served_and_ca(self):
        st, body = self.api("/")
        self.assertEqual(st, 200)
        self.assertIn(b"Tollgate", body)
        if tollgate.STATE.ca.available:
            st, pem = self.api("/api/ca")
            self.assertIn(b"BEGIN CERTIFICATE", pem)

    def test_sitemap(self):
        self.via_proxy("GET", "/a/b/c")
        _, t = self.api("/api/sitemap")
        host = [k for k in t if str(self.up_port) in k][0]
        self.assertIn("a/", t[host])

    def test_decoder_jwt(self):
        hdr = tollgate.base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').rstrip(b"=").decode()
        pay = tollgate.base64.urlsafe_b64encode(b'{"sub":"123","role":"admin"}').rstrip(b"=").decode()
        st, r = self.api("/api/decode", {"op": "jwt_decode", "text": f"{hdr}.{pay}.sig"})
        self.assertEqual(st, 200)
        decoded = json.loads(r["result"])
        self.assertEqual(decoded["payload"]["role"], "admin")
        self.assertTrue(decoded["signature_present"])
        st_bad, _ = self.api("/api/decode", {"op": "jwt_decode", "text": "not-a-jwt"})
        self.assertEqual(st_bad, 400)

    def test_repeater_follow_redirects(self):
        st, r = self.api("/api/repeater/send", {
            "host": "127.0.0.1", "port": self.up_port, "tls": False, "follow_redirects": True,
            "raw": "GET /redir HTTP/1.1\nHost: x\n\n"
        })
        self.assertEqual(st, 200)
        self.assertEqual(r["status"], 200)
        self.assertIn("echo:GET:/final", r["body"])

    def test_flow_note(self):
        self.via_proxy("GET", "/noted")
        _, flows = self.api("/api/flows")
        fid = [f["id"] for f in flows if f["path"] == "/noted"][-1]
        st, _ = self.api("/api/flow/%d/note" % fid, {"note": "check auth"})
        self.assertEqual(st, 200)
        _, d = self.api("/api/flow/%d" % fid)
        self.assertEqual(d["note"], "check auth")

    def test_intruder_export_csv(self):
        st, j = self.api("/api/intruder/start", {
            "host": "127.0.0.1", "port": self.up_port, "tls": False,
            "raw": "GET /\u00a7x\u00a7 HTTP/1.1\nHost: x\n\n", "attack": "sniper", "sets": [["one", "two"]]
        })
        self.assertEqual(st, 200)
        while self.api("/api/intruder/%d" % j["id"])[1]["running"]:
            time.sleep(0.05)
        st_csv, csv_body = self.api("/api/intruder/%d/export.csv" % j["id"])
        self.assertEqual(st_csv, 200)
        txt = csv_body.decode()
        self.assertIn("n,pos,payload,status,length,ms,grep,error", txt)
        self.assertIn("one", txt)

    def test_target_validation_errors(self):
        st1, _ = self.api("/api/repeater/send", {"host": "", "port": 80, "raw": "GET / HTTP/1.1\n\n"})
        self.assertEqual(st1, 400)
        st2, _ = self.api("/api/repeater/send", {"host": "127.0.0.1", "port": 99999, "raw": "GET / HTTP/1.1\n\n"})
        self.assertEqual(st2, 400)


if __name__ == "__main__":
    unittest.main()
