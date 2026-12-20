#!/usr/bin/env python3
"""Tollgate: an intercepting web proxy toolkit for testing your own apps.

Proxy with HTTPS interception, history, intercept queue, Repeater, Intruder,
Decoder, Comparer, scope, site map and match/replace rules. Standard library
only (HTTPS interception shells out to the `openssl` binary).

Only use it against systems you own or are authorised to test.
"""
import argparse
import base64
import csv
import difflib
import gzip
import hashlib
import html
import io
import itertools
import json
import os
import random
import re
import select
import shutil
import glob
import socket
import ssl
import subprocess
import threading
import time
import urllib.parse
import zlib
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.environ.get("TOLLGATE_HOME", os.path.join(os.path.expanduser("~"), ".tollgate"))
MAX_RESP = 20 * 1024 * 1024
MAX_API_BODY = 16 * 1024 * 1024
MAX_FLOWS = 10000
STATIC_RE = re.compile(r"\.(css|js|mjs|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|otf|map|mp4|mp3)$", re.I)


# --------------------------------------------------------------------------
# HTTP message helpers
# --------------------------------------------------------------------------
def to_text(b):
    """bytes -> (str, encoding). Prefer utf-8, fall back to latin-1 (lossless)."""
    try:
        return b.decode("utf-8"), "utf-8"
    except UnicodeDecodeError:
        return b.decode("latin-1"), "latin-1"


def from_text(s, enc="utf-8"):
    try:
        return s.encode(enc)
    except UnicodeEncodeError:
        return s.encode("utf-8")


def split_msg(raw):
    """Return (head_bytes_without_blank_line, body_bytes)."""
    i = raw.find(b"\r\n\r\n")
    if i >= 0:
        return raw[:i], raw[i + 4:]
    i = raw.find(b"\n\n")
    if i >= 0:
        return raw[:i], raw[i + 2:]
    return raw, b""


def norm_crlf(raw):
    head, body = split_msg(raw)
    head = re.sub(rb"\r?\n", b"\r\n", head)
    return head + b"\r\n\r\n" + body


def parse_head(head):
    lines = head.decode("latin-1").split("\r\n")
    first = lines[0]
    headers = []
    for l in lines[1:]:
        if ":" in l:
            k, v = l.split(":", 1)
            headers.append((k.strip(), v.strip()))
    return first, headers


def build_msg(first, headers, body):
    out = first + "\r\n" + "".join("%s: %s\r\n" % h for h in headers) + "\r\n"
    return out.encode("latin-1", "replace") + body


def hget(headers, name, default=None):
    n = name.lower()
    for k, v in headers:
        if k.lower() == n:
            return v
    return default


def hset(headers, name, value):
    n = name.lower()
    out = [(k, v) for k, v in headers if k.lower() != n]
    out.append((name, value))
    return out


def fix_content_length(raw):
    """Make Content-Length match the body (only if the message has a body or the header)."""
    head, body = split_msg(raw)
    first, headers = parse_head(head)
    if hget(headers, "transfer-encoding", "").lower() == "chunked":
        return raw
    has = hget(headers, "content-length") is not None
    method = first.split(" ", 1)[0].upper()
    if body or has or method in ("POST", "PUT", "PATCH"):
        headers = hset(headers, "Content-Length", str(len(body)))
    return build_msg(first, headers, body)


def prep_upstream(raw):
    """Normalise a request for sending: CRLF, correct length, Connection: close."""
    raw = fix_content_length(norm_crlf(raw))
    head, body = split_msg(raw)
    first, headers = parse_head(head)
    headers = [(k, v) for k, v in headers
               if k.lower() not in ("connection", "proxy-connection", "keep-alive", "proxy-authorization")]
    headers.append(("Connection", "close"))
    return build_msg(first, headers, body)


def dechunk(body):
    out, i = b"", 0
    while True:
        j = body.find(b"\r\n", i)
        if j < 0:
            break
        try:
            size = int(body[i:j].split(b";")[0].strip() or b"0", 16)
        except ValueError:
            break
        if size == 0:
            break
        out += body[j + 2:j + 2 + size]
        i = j + 2 + size + 2
    return out


def decode_body(raw):
    """Return the decoded (de-chunked, decompressed) body of an HTTP message."""
    head, body = split_msg(raw)
    _, headers = parse_head(head)
    if hget(headers, "transfer-encoding", "").lower() == "chunked":
        body = dechunk(body)
    enc = hget(headers, "content-encoding", "").lower()
    try:
        if enc == "gzip":
            body = gzip.decompress(body)
        elif enc == "deflate":
            try:
                body = zlib.decompress(body)
            except zlib.error:
                body = zlib.decompress(body, -15)
    except Exception:
        pass
    return body


def editable_response(resp):
    """Decompress / de-chunk a response so it can be edited as plain text."""
    try:
        head, _ = split_msg(resp)
        first, headers = parse_head(head)
        enc = hget(headers, "content-encoding", "").lower()
        body = decode_body(resp)
        if enc in ("gzip", "deflate") and body[:2] == b"\x1f\x8b":
            return resp  # decompression failed, leave untouched
        headers = [(k, v) for k, v in headers
                   if k.lower() not in ("content-encoding", "transfer-encoding", "content-length")]
        headers.append(("Content-Length", str(len(body))))
        return build_msg(first, headers, body)
    except Exception:
        return resp


def read_head(f):
    lines, total = [], 0
    while True:
        l = f.readline(65537)
        if not l:
            return None
        if not lines and l in (b"\r\n", b"\n"):
            continue
        total += len(l)
        if total > (1 << 20):
            return None
        lines.append(l)
        if l in (b"\r\n", b"\n"):
            break
    return b"".join(lines)


def read_body(f, headers):
    if hget(headers, "transfer-encoding", "").lower() == "chunked":
        data = b""
        while True:
            line = f.readline()
            if not line:
                break
            try:
                size = int(line.split(b";")[0].strip() or b"0", 16)
            except ValueError:
                break
            if size == 0:
                while True:  # trailers
                    t = f.readline()
                    if t in (b"\r\n", b"\n", b""):
                        break
                break
            data += f.read(size)
            f.readline()
        return data, True
    n = hget(headers, "content-length")
    if n and n.isdigit():
        return f.read(int(n)), False
    return b"", False


def send_raw(host, port, tls, raw, timeout=20):
    """Send raw request bytes, return raw response bytes. Raises OSError on failure."""
    raw = prep_upstream(raw)
    method = raw.split(b" ", 1)[0].upper()
    s = socket.create_connection((host, port), timeout=timeout)
    try:
        if tls:
            ctx = ssl._create_unverified_context()
            s = ctx.wrap_socket(s, server_hostname=host)
        s.settimeout(timeout)
        s.sendall(raw)
        buf = b""
        while len(buf) < MAX_RESP:
            try:
                chunk = s.recv(65536)
            except socket.timeout:
                if buf:
                    break
                raise
            except ssl.SSLError:
                break
            if not chunk:
                break
            buf += chunk
            i = buf.find(b"\r\n\r\n")
            if i >= 0:
                first, headers = parse_head(buf[:i])
                parts = first.split(" ")
                code = parts[1] if len(parts) > 1 else ""
                if method == b"HEAD" or code in ("204", "304") or code.startswith("1"):
                    break
                body = buf[i + 4:]
                cl = hget(headers, "content-length")
                if cl and cl.isdigit() and len(body) >= int(cl):
                    break
                if hget(headers, "transfer-encoding", "").lower() == "chunked" and body.endswith(b"0\r\n\r\n"):
                    break
        return buf
    finally:
        try:
            s.close()
        except OSError:
            pass


def status_of(resp):
    m = re.match(rb"HTTP/\d(?:\.\d)? (\d{3})", resp or b"")
    return int(m.group(1)) if m else None


# --------------------------------------------------------------------------
# Certificates (openssl CLI)
# --------------------------------------------------------------------------
def _find_openssl():
    p = shutil.which("openssl")
    if p:
        return p
    if os.name == "nt":
        for cand in (
            r"C:\Program Files\Git\usr\bin\openssl.exe",
            r"C:\Program Files\OpenSSL-Win64\bin\openssl.exe",
            r"C:\Program Files (x86)\OpenSSL-Win32\bin\openssl.exe",
        ):
            if os.path.exists(cand):
                return cand
    return None


class CertAuthority:
    def __init__(self, directory):
        self.dir = directory
        os.makedirs(directory, exist_ok=True)
        self.ca_key = os.path.join(directory, "ca.key")
        self.ca_pem = os.path.join(directory, "ca.pem")
        self.leaf_key = os.path.join(directory, "leaf.key")
        self.ctx_cache = {}
        self.lock = threading.Lock()
        self.openssl = _find_openssl()
        self.available = bool(self.openssl)
        if not self.available:
            self.error = "openssl not found"
            return
        try:
            self._ensure()
        except Exception as e:  # openssl missing or failed
            self.available = False
            self.error = str(e)

    def _run(self, *args):
        subprocess.run((self.openssl,) + args, check=True, capture_output=True)

    @staticmethod
    def _restrict_file(path):
        if os.name != "nt" and os.path.exists(path):
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass

    def _ensure(self):
        if os.path.exists(self.ca_pem):
            txt = subprocess.run([self.openssl, "x509", "-in", self.ca_pem, "-noout", "-text"],
                                 capture_output=True, text=True).stdout
            if "Certificate Sign" not in txt:  # CA from an older build lacks key usage; rebuild it
                for f in glob.glob(os.path.join(self.dir, "*.pem")) + glob.glob(os.path.join(self.dir, "*.csr")):
                    os.remove(f)
        if not os.path.exists(self.ca_pem):
            self._run("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", self.ca_key,
                      "-out", self.ca_pem, "-days", "3650", "-subj", "/CN=Tollgate CA/O=Tollgate local",
                      "-addext", "basicConstraints=critical,CA:TRUE",
                      "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                      "-addext", "subjectKeyIdentifier=hash")
            self._restrict_file(self.ca_key)
        if not os.path.exists(self.leaf_key):
            self._run("genrsa", "-out", self.leaf_key, "2048")
            self._restrict_file(self.leaf_key)

    def spki_hash(self):
        pub = subprocess.run([self.openssl, "x509", "-in", self.ca_pem, "-pubkey", "-noout"],
                             capture_output=True, check=True).stdout
        der = subprocess.run([self.openssl, "pkey", "-pubin", "-outform", "der"], input=pub,
                             capture_output=True, check=True).stdout
        return base64.b64encode(hashlib.sha256(der).digest()).decode()

    def context_for(self, host):
        with self.lock:
            if host in self.ctx_cache:
                return self.ctx_cache[host]
            safe = re.sub(r"[^A-Za-z0-9.\-]", "_", host)
            cn = re.sub(r"[^A-Za-z0-9.\-:]", "_", host)[:60] or "localhost"
            crt = os.path.join(self.dir, "host_%s.pem" % safe)
            if not os.path.exists(crt):
                csr = crt + ".csr"
                ext = crt + ".ext"
                is_ip = re.match(r"^[\d.]+$", host) or ":" in host
                san = ("IP:" if is_ip else "DNS:") + cn
                with open(ext, "w") as fh:
                    fh.write("subjectAltName=%s\nbasicConstraints=critical,CA:FALSE\n"
                             "keyUsage=critical,digitalSignature,keyEncipherment\n"
                             "extendedKeyUsage=serverAuth\n"
                             "subjectKeyIdentifier=hash\n"
                             "authorityKeyIdentifier=keyid\n" % san)
                try:
                    self._run("req", "-new", "-key", self.leaf_key, "-subj", "/CN=" + cn, "-out", csr)
                    self._run("x509", "-req", "-in", csr, "-CA", self.ca_pem, "-CAkey", self.ca_key,
                              "-set_serial", str(random.getrandbits(63)), "-days", "365", "-extfile", ext, "-out", crt)
                finally:
                    for tmp in (csr, ext):
                        if os.path.exists(tmp):
                            try:
                                os.remove(tmp)
                            except OSError:
                                pass
            chain = crt + ".chain"
            if not os.path.exists(chain):  # present leaf + CA so browsers can match the CA by key hash
                with open(chain, "wb") as out, open(crt, "rb") as a, open(self.ca_pem, "rb") as b:
                    out.write(a.read() + b"\n" + b.read())
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(chain, self.leaf_key)
            self.ctx_cache[host] = ctx
            return ctx


# --------------------------------------------------------------------------
# Shared state
# --------------------------------------------------------------------------
class State:
    def __init__(self):
        self.lock = threading.RLock()
        self.flows = []
        self.next_id = 1
        self.intercept = False
        self.intercept_resp = False
        self.skip_static = True
        self.mitm = True
        self.scope = []          # substrings / regexes; empty = everything
        self.rules = []          # {enabled, where: request|response, match, replace, regex}
        self.pending = {}        # id -> dict(event, action, raw)
        self.jobs = {}
        self.next_job = 1
        self.ca = CertAuthority(DATA_DIR)

    def in_scope(self, url):
        if not self.scope:
            return True
        for s in self.scope:
            try:
                if re.search(s, url):
                    return True
            except re.error:
                if s in url:
                    return True
        return False

    def add_flow(self, **kw):
        with self.lock:
            f = dict(id=self.next_id, time=time.time(), resp=b"", status=None, length=0, ms=None,
                     edited=False, note="", req=b"")
            f.update(kw)
            self.next_id += 1
            self.flows.append(f)
            if len(self.flows) > MAX_FLOWS:
                del self.flows[:len(self.flows) - MAX_FLOWS]
            return f

    def apply_rules(self, raw, where):
        for r in self.rules:
            if not r.get("enabled", True) or r.get("where") != where or not r.get("match"):
                continue
            try:
                head, body = split_msg(raw)
                full = head + b"\r\n\r\n" + body
                m = r["match"].encode()
                rep = r.get("replace", "").encode()
                if r.get("regex"):
                    full = re.sub(m, rep, full)
                else:
                    full = full.replace(m, rep)
                raw = fix_content_length(full) if where == "request" else full
            except Exception:
                pass
        return raw


STATE = None


# --------------------------------------------------------------------------
# Proxy
# --------------------------------------------------------------------------
class ProxyServer:
    def __init__(self, host, port):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((host, port))
        self.sock.listen(128)
        self.port = self.sock.getsockname()[1]

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass

    def serve_forever(self):
        while True:
            try:
                conn, addr = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self.handle, args=(conn,), daemon=True).start()

    def handle(self, conn):
        f = None
        tf = None
        tls = None
        try:
            conn.settimeout(30)
            f = conn.makefile("rb")
            head = read_head(f)
            if not head:
                return
            first, headers = parse_head(head.rstrip(b"\r\n"))
            parts = first.split(" ")
            if len(parts) < 3:
                return
            method, target = parts[0], parts[1]
            if method.upper() == "CONNECT":
                host, _, port = target.rpartition(":")
                host = host or target
                port = int(port) if port.isdigit() else 443
                conn.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
                if STATE.mitm and STATE.ca.available:
                    tls = STATE.ca.context_for(host).wrap_socket(conn, server_side=True)
                    tls.settimeout(30)
                    tf = tls.makefile("rb")
                    h2 = read_head(tf)
                    if not h2:
                        return
                    self.exchange(tls, tf, h2, "https", host, port)
                else:
                    self.tunnel(conn, host, port)
            else:
                self.exchange(conn, f, head, "http", None, None)
        except (OSError, ssl.SSLError, ValueError):
            pass
        finally:
            for h in (tf, f, tls, conn):
                if h is not None:
                    try:
                        h.close()
                    except OSError:
                        pass

    def tunnel(self, conn, host, port):
        flow = STATE.add_flow(scheme="tunnel", host=host, port=port, method="CONNECT", path="%s:%d" % (host, port),
                              req=b"CONNECT %s:%d HTTP/1.1\r\n\r\n" % (host.encode(), port),
                              note="HTTPS tunnelled, not decrypted")
        try:
            up = socket.create_connection((host, port), timeout=15)
        except OSError as e:
            flow["note"] = "connect failed: %s" % e
            return
        total = 0
        try:
            socks = [conn, up]
            while True:
                r, _, _ = select.select(socks, [], [], 60)
                if not r:
                    break
                for s in r:
                    data = s.recv(65536)
                    if not data:
                        return
                    total += len(data)
                    (up if s is conn else conn).sendall(data)
        finally:
            flow["length"] = total
            up.close()

    def hold(self, flow, kind, raw):
        key = str(flow["id"]) + ("r" if kind == "res" else "")
        item = dict(event=threading.Event(), action=None, raw=raw, flow=flow, kind=kind)
        with STATE.lock:
            STATE.pending[key] = item
        flow["note"] = "request held" if kind == "req" else "response held"
        item["event"].wait(600)
        with STATE.lock:
            STATE.pending.pop(key, None)
        return item

    def exchange(self, conn, f, head, scheme, host, port):
        first, headers = parse_head(head.rstrip(b"\r\n"))
        method, target, ver = first.split(" ", 2)
        if scheme == "http":
            u = urllib.parse.urlsplit(target)
            if not u.hostname:  # origin-form sent straight to us
                hh = hget(headers, "host", "")
                hn, _, hp = hh.partition(":")
                host, port, path = hn, int(hp or 80), target
                if not host:
                    conn.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
                    return
            else:
                host, port = u.hostname, u.port or 80
                path = (u.path or "/") + ("?" + u.query if u.query else "")
        else:
            path = target
        body, chunked = read_body(f, headers)
        hdrs = [(k, v) for k, v in headers if k.lower() not in ("proxy-connection", "proxy-authorization")]
        if chunked:
            hdrs = [(k, v) for k, v in hdrs if k.lower() != "transfer-encoding"]
            hdrs.append(("Content-Length", str(len(body))))
        raw = build_msg("%s %s %s" % (method, path, ver), hdrs, body)
        default = 443 if scheme == "https" else 80
        url = "%s://%s%s%s" % (scheme, host, "" if port == default else ":%d" % port, path)
        flow = STATE.add_flow(scheme=scheme, host=host, port=port, method=method, path=path, req=raw)

        is_static = bool(STATE.skip_static and STATIC_RE.search(path.split("?")[0]))
        if STATE.intercept and STATE.in_scope(url) and not is_static:
            item = self.hold(flow, "req", raw)
            if item["action"] != "forward":
                flow["note"] = "dropped"
                return
            if item["raw"] != raw:
                flow["edited"] = True
                raw = item["raw"]
                flow["req"] = raw
                m = re.match(rb"([A-Za-z]+) (\S+)", raw)  # keep history row in sync with the edit
                if m:
                    method, path = m.group(1).decode("latin-1"), m.group(2).decode("latin-1")
                    flow["method"], flow["path"] = method, path
            flow["note"] = ""
        raw = STATE.apply_rules(raw, "request")
        t0 = time.time()
        try:
            resp = send_raw(host, port, scheme == "https", raw)
        except (OSError, ssl.SSLError) as e:
            flow["note"] = "upstream error: %s" % e
            msg = ("Tollgate could not reach %s:%d: %s" % (host, port, e)).encode()
            conn.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nConnection: close\r\n"
                         b"Content-Length: %d\r\n\r\n" % len(msg) + msg)
            return
        resp = STATE.apply_rules(resp, "response")
        flow["ms"] = int((time.time() - t0) * 1000)
        flow["resp"] = resp
        flow["status"] = status_of(resp)
        flow["length"] = len(split_msg(resp)[1])
        if STATE.intercept and STATE.intercept_resp and STATE.in_scope(url) and not is_static:
            view = editable_response(resp)
            item = self.hold(flow, "res", view)
            if item["action"] != "forward":
                flow["note"] = "response dropped"
                return
            if item["raw"] != view:
                resp = item["raw"]
                flow["edited"] = True
            else:
                resp = view
            flow["resp"] = resp
            flow["status"] = status_of(resp)
            flow["length"] = len(split_msg(resp)[1])
            flow["note"] = ""
        try:
            conn.sendall(resp)
        except OSError:
            pass


# --------------------------------------------------------------------------
# Intruder
# --------------------------------------------------------------------------
def intruder_requests(template, attack, sets):
    parts = template.split("\u00a7")
    if len(parts) % 2 == 0:
        raise ValueError("unbalanced \u00a7 markers")
    defaults = parts[1::2]
    n = len(defaults)
    if n == 0:
        raise ValueError("no payload positions marked with \u00a7...\u00a7")
    if not sets or not sets[0]:
        raise ValueError("payload set 1 is empty")

    def build(vals):
        out = []
        for i, p in enumerate(parts):
            out.append(vals[i // 2] if i % 2 else p)
        return "".join(out)

    if attack == "sniper":
        for pos in range(n):
            for p in sets[0]:
                v = list(defaults)
                v[pos] = p
                yield (pos + 1, (p,), build(v))
    elif attack == "battering_ram":
        for p in sets[0]:
            yield (0, (p,), build([p] * n))
    elif attack in ("pitchfork", "cluster_bomb"):
        if len(sets) < n or any(not s for s in sets[:n]):
            raise ValueError("need a non-empty payload set for each of the %d positions" % n)
        gen = zip(*sets[:n]) if attack == "pitchfork" else itertools.product(*sets[:n])
        for combo in gen:
            yield (0, tuple(combo), build(list(combo)))
    else:
        raise ValueError("unknown attack type")


def intruder_count(template, attack, sets):
    n = (template.count("\u00a7")) // 2
    l = [len(s) for s in sets]
    if not l or n == 0:
        return 0
    if attack == "sniper":
        return n * l[0]
    if attack == "battering_ram":
        return l[0]
    if attack == "pitchfork":
        return min(l[:n]) if len(l) >= n else 0
    t = 1
    for x in l[:n]:
        t *= x
    return t if len(l) >= n else 0


def run_intruder(job, host, port, tls, template, attack, sets, threads, enc, delay_ms=0, grep=()):
    def one(args):
        if job["stop"]:
            return
        idx, (pos, payload, text) = args
        t0 = time.time()
        row = dict(n=idx, pos=pos, payload=" | ".join(payload), status=None, length=None, ms=None, error="", grep="")
        try:
            sent = from_text(text, enc)
            resp = send_raw(host, port, tls, sent, timeout=15)
            row["status"] = status_of(resp)
            row["length"] = len(split_msg(resp)[1])
            if grep:
                hay = (resp + decode_body(resp)).lower()
                row["grep"] = "; ".join(g for g in grep if g.lower().encode("utf-8", "replace") in hay)
            if idx <= 3000:
                job["resp"][idx] = resp[:100000]
                job["req"][idx] = prep_upstream(sent)
        except Exception as e:
            row["error"] = str(e)[:120]
        row["ms"] = int((time.time() - t0) * 1000)
        with STATE.lock:
            job["results"].append(row)
            job["done"] += 1
        if delay_ms > 0 and not job["stop"]:
            time.sleep(delay_ms / 1000.0)  # cooldown between requests, per worker

    try:
        reqs = enumerate(intruder_requests(template, attack, sets), 1)
        with ThreadPoolExecutor(max_workers=max(1, min(threads, 50))) as ex:
            list(ex.map(one, reqs))
    finally:
        job["running"] = False


# --------------------------------------------------------------------------
# Decoder / Comparer
# --------------------------------------------------------------------------
def decoder(op, text):
    b = text.encode("utf-8")
    if op == "url_encode":
        return urllib.parse.quote(text, safe="")
    if op == "url_decode":
        return urllib.parse.unquote_plus(text)
    if op == "base64_encode":
        return base64.b64encode(b).decode()
    if op == "base64_decode":
        t = text.strip()
        t += "=" * (-len(t) % 4)
        raw = base64.b64decode(t.replace("-", "+").replace("_", "/"))
        return to_text(raw)[0]
    if op == "html_encode":
        return html.escape(text)
    if op == "html_decode":
        return html.unescape(text)
    if op == "hex_encode":
        return b.hex()
    if op == "hex_decode":
        return to_text(bytes.fromhex(re.sub(r"[\s:]|0x", "", text)))[0]
    if op == "gzip_decompress":
        return to_text(gzip.decompress(base64.b64decode(text)))[0]
    if op == "jwt_decode":
        parts = text.strip().split(".")
        if len(parts) not in (2, 3):
            raise ValueError("invalid JWT: expected 2 or 3 dot-separated parts")
        def _b64u(s):
            s += "=" * (-len(s) % 4)
            return json.loads(base64.urlsafe_b64decode(s).decode("utf-8"))
        out = {"header": _b64u(parts[0]), "payload": _b64u(parts[1])}
        if len(parts) == 3:
            out["signature_present"] = bool(parts[2])
        return json.dumps(out, indent=2)
    if op in ("md5", "sha1", "sha256", "sha512"):
        return hashlib.new(op, b).hexdigest()
    raise ValueError("unknown operation")


def compare(a, b, mode):
    if mode == "lines":
        ta, tb = a.splitlines(True), b.splitlines(True)
    else:
        ta, tb = re.findall(r"\s+|\w+|[^\w\s]", a), re.findall(r"\s+|\w+|[^\w\s]", b)
    sm = difflib.SequenceMatcher(None, ta, tb, autojunk=False)
    sa, sb = [], []
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag == "equal":
            sa.append(["eq", "".join(ta[i1:i2])])
            sb.append(["eq", "".join(tb[j1:j2])])
        else:
            if i2 > i1:
                sa.append(["del", "".join(ta[i1:i2])])
            if j2 > j1:
                sb.append(["ins", "".join(tb[j1:j2])])
    return {"a": sa, "b": sb, "ratio": round(sm.ratio(), 4)}


# --------------------------------------------------------------------------
# UI / API server
# --------------------------------------------------------------------------
def flow_summary(f):
    return dict(id=f["id"], time=f["time"], scheme=f["scheme"], host=f["host"], port=f["port"],
                method=f["method"], path=f["path"], status=f["status"], length=f["length"],
                ms=f["ms"], edited=f["edited"], note=f["note"])


def flow_detail(f):
    d = flow_summary(f)
    d["req"], d["req_enc"] = to_text(f["req"])
    d["resp"], d["resp_enc"] = to_text(f["resp"])
    body = decode_body(f["resp"]) if f["resp"] else b""
    d["body"] = body[:2_000_000].decode("utf-8", "replace")
    head, _ = split_msg(f["resp"]) if f["resp"] else (b"", b"")
    _, hh = parse_head(head) if head else ("", [])
    d["content_type"] = hget(hh, "content-type", "")
    return d


def send_with_redirects(host, port, tls, raw, max_redirects=5):
    """Send a request and optionally follow 3xx redirects up to max_redirects hops."""
    cur_host, cur_port, cur_tls, cur_raw = host, port, tls, raw
    for _ in range(max_redirects + 1):
        resp = send_raw(cur_host, cur_port, cur_tls, cur_raw)
        code = status_of(resp)
        if code not in (301, 302, 303, 307, 308):
            return resp
        head, _ = split_msg(resp)
        _, hh = parse_head(head)
        loc = hget(hh, "location")
        if not loc:
            return resp
        base = "%s://%s:%d" % ("https" if cur_tls else "http", cur_host, cur_port)
        u = urllib.parse.urlsplit(urllib.parse.urljoin(base, loc))
        if not u.hostname or u.scheme not in ("http", "https"):
            return resp
        cur_tls = u.scheme == "https"
        cur_host = u.hostname
        cur_port = u.port or (443 if cur_tls else 80)
        path = (u.path or "/") + ("?" + u.query if u.query else "")
        req_head, req_body = split_msg(norm_crlf(cur_raw))
        first, req_hdrs = parse_head(req_head)
        method = first.split(" ", 1)[0]
        if code in (301, 302, 303) and method not in ("GET", "HEAD"):
            method = "GET"
            req_body = b""
        req_hdrs = hset(req_hdrs, "Host", cur_host if cur_port in (80, 443) else "%s:%d" % (cur_host, cur_port))
        cur_raw = build_msg("%s %s HTTP/1.1" % (method, path), req_hdrs, req_body)
    return resp


def _validate_target(host, port):
    h = (host or "").strip()
    if not h or any(c.isspace() for c in h):
        raise ValueError("invalid target host")
    p = int(port)
    if not (1 <= p <= 65535):
        raise ValueError("port must be between 1 and 65535")
    return h, p


class Api(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def handle_one_request(self):
        try:
            super().handle_one_request()
        except (BrokenPipeError, ConnectionResetError, OSError):
            self.close_connection = True

    # -- plumbing
    def _send(self, code, body, ctype="application/json", extra=None):
        if isinstance(body, (dict, list)):
            body = json.dumps(body).encode()
        elif isinstance(body, str):
            body = body.encode()
        try:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass

    def _guard(self, post):
        # Defend the local control API against DNS rebinding and cross-site requests.
        host = (self.headers.get("Host") or "").split(":")[0]
        if host not in ("127.0.0.1", "localhost", "[::1]") and not os.environ.get("TOLLGATE_ALLOW_HOST"):
            self._send(403, {"error": "bad host header"})
            return False
        if post and self.headers.get("X-Tollgate") != "1":
            self._send(403, {"error": "missing X-Tollgate header"})
            return False
        return True

    def _json(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n < 0 or n > MAX_API_BODY:
            raise ValueError("request body too large")
        return json.loads(self.rfile.read(n) or b"{}")

    # -- routes
    def do_GET(self):
        if not self._guard(False):
            return
        u = urllib.parse.urlsplit(self.path)
        p, q = u.path, urllib.parse.parse_qs(u.query)
        S = STATE
        if p in ("/", "/index.html"):
            with open(os.path.join(HERE, "static", "index.html"), "rb") as fh:
                return self._send(200, fh.read(), "text/html; charset=utf-8")
        if p == "/api/flows":
            since = int(q.get("since", ["0"])[0])
            with S.lock:
                rows = [flow_summary(f) for f in S.flows if f["id"] > since]
            return self._send(200, rows)
        m = re.match(r"^/api/flow/(\d+)$", p)
        if m:
            fid = int(m.group(1))
            with S.lock:
                f = next((x for x in S.flows if x["id"] == fid), None)
            return self._send(200, flow_detail(f)) if f else self._send(404, {"error": "not found"})
        if p == "/api/intercept":
            with S.lock:
                items = []
                for key, it in sorted(S.pending.items(), key=lambda kv: (int(kv[0].rstrip("r")), kv[0])):
                    t, e = to_text(it["raw"])
                    f = it["flow"]
                    items.append(dict(id=key, kind=it["kind"], host=f["host"], method=f["method"], path=f["path"],
                                      scheme=f["scheme"], port=f["port"], raw=t, enc=e))
            return self._send(200, items)
        if p == "/api/settings":
            return self._send(200, dict(intercept=S.intercept, intercept_resp=S.intercept_resp, skip_static=S.skip_static,
                                        browser=find_browser() or "", mitm=S.mitm, mitm_available=S.ca.available,
                                        scope=S.scope, rules=S.rules, proxy_port=PROXY_PORT))
        if p == "/api/sitemap":
            tree = {}
            with S.lock:
                for f in S.flows:
                    if f["scheme"] == "tunnel":
                        continue
                    h = "%s://%s" % (f["scheme"], f["host"] if f["port"] in (80, 443) else "%s:%d" % (f["host"], f["port"]))
                    path = f["path"].split("?")[0]
                    node = tree.setdefault(h, {})
                    for seg in [s for s in path.split("/") if s]:
                        node = node.setdefault(seg + "/", {})
                    node.setdefault("__ids", []).append(f["id"])
            return self._send(200, tree)
        m = re.match(r"^/api/intruder/(\d+)$", p)
        if m:
            job = S.jobs.get(int(m.group(1)))
            if not job:
                return self._send(404, {"error": "no such job"})
            since = int(q.get("since", ["0"])[0])
            with S.lock:
                res = job["results"][since:]
            return self._send(200, dict(total=job["total"], done=job["done"], running=job["running"],
                                        results=res, error=job.get("error", "")))
        m = re.match(r"^/api/intruder/(\d+)/export\.csv$", p)
        if m:
            job = S.jobs.get(int(m.group(1)))
            if not job:
                return self._send(404, {"error": "no such job"})
            buf = io.StringIO()
            w = csv.writer(buf)
            w.writerow(["n", "pos", "payload", "status", "length", "ms", "grep", "error"])
            with S.lock:
                for row in job["results"]:
                    w.writerow([row["n"], row["pos"], row["payload"], row["status"],
                                row["length"], row["ms"], row["grep"], row["error"]])
            return self._send(200, buf.getvalue(), "text/csv; charset=utf-8",
                              {"Content-Disposition": "attachment; filename=intruder-%s.csv" % m.group(1)})
        m = re.match(r"^/api/intruder/(\d+)/(\d+)$", p)
        if m:
            job = S.jobs.get(int(m.group(1)))
            r = job and job["resp"].get(int(m.group(2)))
            if r is None:
                return self._send(404, {"error": "response not stored"})
            t, e = to_text(r)
            rq, _ = to_text(job["req"].get(int(m.group(2)), b""))
            return self._send(200, dict(resp=t, req=rq))
        if p == "/api/ca":
            if not S.ca.available:
                return self._send(500, {"error": "openssl unavailable"})
            with open(S.ca.ca_pem, "rb") as fh:
                return self._send(200, fh.read(), "application/x-pem-file",
                                  {"Content-Disposition": "attachment; filename=tollgate-ca.pem"})
        if p == "/api/export":
            with S.lock:
                data = [dict(flow_detail(f), req_b64=base64.b64encode(f["req"]).decode(),
                             resp_b64=base64.b64encode(f["resp"]).decode()) for f in S.flows]
            return self._send(200, data, extra={"Content-Disposition": "attachment; filename=tollgate-project.json"})
        self._send(404, {"error": "not found"})

    def do_POST(self):
        if not self._guard(True):
            return
        p = urllib.parse.urlsplit(self.path).path
        S = STATE
        try:
            d = self._json()
        except ValueError:
            return self._send(400, {"error": "bad json"})
        try:
            if p == "/api/settings":
                if "intercept" in d:
                    S.intercept = bool(d["intercept"])
                    if not S.intercept:  # release everything held
                        with S.lock:
                            for it in S.pending.values():
                                it["action"] = "forward"
                                it["event"].set()
                if "intercept_resp" in d:
                    S.intercept_resp = bool(d["intercept_resp"])
                if "skip_static" in d:
                    S.skip_static = bool(d["skip_static"])
                if "mitm" in d:
                    S.mitm = bool(d["mitm"])
                if "scope" in d:
                    S.scope = [s for s in d["scope"] if s.strip()]
                if "rules" in d:
                    S.rules = d["rules"]
                return self._send(200, {"ok": True})
            m = re.match(r"^/api/intercept/(\d+r?)$", p)
            if m:
                it = S.pending.get(m.group(1))
                if not it:
                    return self._send(404, {"error": "already handled"})
                if d.get("action") == "forward":
                    if "raw" in d:
                        raw = from_text(d["raw"], d.get("enc", "utf-8"))
                        if raw != it["raw"]:
                            raw = fix_content_length(norm_crlf(raw))
                        it["raw"] = raw
                    it["action"] = "forward"
                else:
                    it["action"] = "drop"
                it["event"].set()
                return self._send(200, {"ok": True})
            if p == "/api/browser/open":
                return self._send(200, open_browser(d.get("url", "")))
            if p == "/api/flows/clear":
                with S.lock:
                    S.flows.clear()
                return self._send(200, {"ok": True})
            m = re.match(r"^/api/flow/(\d+)/note$", p)
            if m:
                fid = int(m.group(1))
                with S.lock:
                    f = next((x for x in S.flows if x["id"] == fid), None)
                    if not f:
                        return self._send(404, {"error": "not found"})
                    f["note"] = str(d.get("note", ""))[:500]
                return self._send(200, {"ok": True})
            if p == "/api/repeater/send":
                host, port = _validate_target(d.get("host"), d.get("port"))
                raw = from_text(d["raw"], d.get("enc", "utf-8"))
                t0 = time.time()
                try:
                    if d.get("follow_redirects"):
                        resp = send_with_redirects(host, port, bool(d.get("tls")), raw)
                    else:
                        resp = send_raw(host, port, bool(d.get("tls")), raw)
                except Exception as e:
                    return self._send(200, dict(error=str(e)))
                ms = int((time.time() - t0) * 1000)
                t, e = to_text(resp)
                body = decode_body(resp)
                head, _ = split_msg(resp)
                _, hh = parse_head(head)
                return self._send(200, dict(resp=t, status=status_of(resp), length=len(split_msg(resp)[1]), ms=ms,
                                            body=body[:2_000_000].decode("utf-8", "replace"),
                                            content_type=hget(hh, "content-type", "")))
            if p == "/api/intruder/start":
                host, port = _validate_target(d.get("host"), d.get("port"))
                sets = [[x for x in s] for s in d["sets"]]
                tmpl = d["raw"]
                total = intruder_count(tmpl, d["attack"], sets)
                if total <= 0:
                    return self._send(400, {"error": "nothing to send: mark positions with \u00a7 and add payloads"})
                if total > 200000:
                    return self._send(400, {"error": "too many requests (%d, limit 200000)" % total})
                list(itertools.islice(intruder_requests(tmpl, d["attack"], sets), 1))  # validate
                with S.lock:
                    jid = S.next_job
                    S.next_job += 1
                    job = dict(id=jid, total=total, done=0, running=True, stop=False, results=[], resp={}, req={})
                    S.jobs[jid] = job
                threading.Thread(target=run_intruder, daemon=True,
                                 args=(job, host, port, bool(d.get("tls")), tmpl, d["attack"],
                                       sets, max(1, min(int(d.get("threads", 5)), 50)), d.get("enc", "utf-8"),
                                       max(0, min(int(d.get("delay", 0)), 60000)),
                                       [g for g in d.get("grep", []) if g])).start()
                return self._send(200, dict(id=jid, total=total))
            m = re.match(r"^/api/intruder/(\d+)/stop$", p)
            if m:
                job = S.jobs.get(int(m.group(1)))
                if job:
                    job["stop"] = True
                return self._send(200, {"ok": True})
            if p == "/api/decode":
                return self._send(200, dict(result=decoder(d["op"], d["text"])))
            if p == "/api/compare":
                return self._send(200, compare(d["a"], d["b"], d.get("mode", "words")))
        except ValueError as e:
            return self._send(400, {"error": str(e)})
        except Exception as e:
            return self._send(400, {"error": "%s: %s" % (type(e).__name__, e)})
        self._send(404, {"error": "not found"})


PROXY_PORT = 8080
PROXY_HOST = "127.0.0.1"
BROWSER_PROCS = []


def find_browser():
    env = os.environ.get("TOLLGATE_BROWSER")
    if env and os.path.exists(env):
        return env
    for n in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "chrome", "microsoft-edge",
              "msedge", "brave-browser"):
        p = shutil.which(n)
        if p:
            return p
    cands = ["/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
             "/Applications/Chromium.app/Contents/MacOS/Chromium",
             "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
             "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser"]
    for base in (os.environ.get("PROGRAMFILES"), os.environ.get("PROGRAMFILES(X86)"), os.environ.get("LOCALAPPDATA")):
        if base:
            cands += [os.path.join(base, "Google", "Chrome", "Application", "chrome.exe"),
                      os.path.join(base, "Microsoft", "Edge", "Application", "msedge.exe"),
                      os.path.join(base, "Chromium", "Application", "chrome.exe")]
    for root in (os.environ.get("PLAYWRIGHT_BROWSERS_PATH"), os.path.expanduser("~/.cache/ms-playwright")):
        if root:
            cands += sorted(glob.glob(os.path.join(root, "chromium-*", "chrome-linux*", "chrome")))
    for c in cands:
        if c and os.path.exists(c):
            return c
    return None


def open_browser(url):
    """Launch Chromium with its own profile, pointed at the proxy and trusting only Tollgate's CA key."""
    b = find_browser()
    if not b:
        raise ValueError("Chrome/Chromium not found. Install it or set TOLLGATE_BROWSER=/path/to/browser")
    url = (url or "").strip() or "about:blank"
    if "://" not in url and url != "about:blank" and not url.startswith(("about:", "chrome:")):
        url = "http://" + url
    profile = os.path.join(DATA_DIR, "browser-profile")
    os.makedirs(profile, exist_ok=True)
    host = "127.0.0.1" if PROXY_HOST in ("0.0.0.0", "") else PROXY_HOST
    args = [b, "--proxy-server=http://%s:%d" % (host, PROXY_PORT), "--proxy-bypass-list=<-loopback>",
            "--user-data-dir=" + profile, "--no-first-run", "--no-default-browser-check", "--disable-quic",
            # keep the browser's own background traffic (updates, telemetry, sync) out of your history
            "--disable-background-networking", "--disable-component-update", "--disable-sync", "--disable-default-apps",
            "--metrics-recording-only", "--no-pings", "--disable-client-side-phishing-detection",
            "--disable-domain-reliability", "--safebrowsing-disable-auto-update", "--disable-breakpad",
            "--disable-features=OptimizationHints,MediaRouter,Translate,AutofillServerCommunication,CertificateTransparencyComponentUpdater"]
    if STATE.ca.available:
        args.append("--ignore-certificate-errors-spki-list=" + STATE.ca.spki_hash())
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        args.append("--no-sandbox")  # Chromium refuses to start as root otherwise
    if os.environ.get("TOLLGATE_BROWSER_HEADLESS"):
        args.append("--headless=new")
    args.append(url)
    proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    BROWSER_PROCS.append(proc)
    return {"ok": True, "browser": b, "pid": proc.pid}


def start(host="127.0.0.1", proxy_port=8080, ui_port=8081):
    global STATE, PROXY_PORT, PROXY_HOST
    STATE = State()
    proxy = ProxyServer(host, proxy_port)
    PROXY_PORT = proxy.port
    PROXY_HOST = host
    ui = ThreadingHTTPServer((host, ui_port), Api)
    ui.daemon_threads = True
    threading.Thread(target=proxy.serve_forever, daemon=True).start()
    threading.Thread(target=ui.serve_forever, daemon=True).start()
    return proxy, ui


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--proxy-port", type=int, default=8080)
    ap.add_argument("--ui-port", type=int, default=8081)
    a = ap.parse_args()
    proxy, ui = start(a.host, a.proxy_port, a.ui_port)
    print("Tollgate running")
    print("  UI:     http://%s:%d" % (a.host, ui.server_address[1]))
    print("  Proxy:  %s:%d   (CA cert: http://%s:%d/api/ca)" % (a.host, proxy.port, a.host, ui.server_address[1]))
    if not STATE.ca.available:
        print("  note: openssl not found, HTTPS will be tunnelled, not decrypted")
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
