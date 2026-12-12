#!/usr/bin/env python3
"""Tests for scripts/crates-proxy.py's request policy: python3 -I tests/crates-proxy-test.py

The path and header decisions as functions, then the handler end to end over a Unix socket against a fake
upstream (no network): what goes upstream, what comes back, the caps and the budget."""
import http.client
import importlib.util
import json
import os
import socket
import sys
import tempfile
import threading

sys.dont_write_bytecode = True
here = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("cp", os.path.join(here, "..", "scripts", "crates-proxy.py"))
cp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cp)

fails = 0


def check(name, ok, detail=""):
    global fails
    if not ok:
        fails += 1
        print(f"FAIL {name} {detail}")


# --- route: what cargo asks for is served, from the right host ---
for target, kind, host, path in [
    ("/index/config.json", "config", None, None),
    ("/index/1/a", "index", cp.INDEX_HOST, "/1/a"),
    ("/index/2/cc", "index", cp.INDEX_HOST, "/2/cc"),
    ("/index/3/s/syn", "index", cp.INDEX_HOST, "/3/s/syn"),
    ("/index/se/rd/serde", "index", cp.INDEX_HOST, "/se/rd/serde"),
    ("/index/cf/g-/cfg-if", "index", cp.INDEX_HOST, "/cf/g-/cfg-if"),
    ("/index/pr/oc/proc-macro2", "index", cp.INDEX_HOST, "/pr/oc/proc-macro2"),
    ("/crates/serde/1.0.219/download", "crate", cp.CRATES_HOST, "/crates/serde/1.0.219/download"),
    ("/crates/Inflector/0.11.4/download", "crate", cp.CRATES_HOST, "/crates/Inflector/0.11.4/download"),
    ("/crates/x/1.0.0-rc.1+build.5/download", "crate", cp.CRATES_HOST, "/crates/x/1.0.0-rc.1+build.5/download"),
]:
    why, r = cp.route("GET", target)
    check(f"route {target}", why is None and (r.kind, r.host, r.path) == (kind, host, path), (why, r and vars(r)))

# --- route: everything else is refused ---
long_name = "a" * 65
for method, target in [
    ("POST", "/index/se/rd/serde"), ("PUT", "/crates/serde/1.0.0/download"), ("HEAD", "/index/config.json"),
    ("DELETE", "/index/1/a"), ("CONNECT", "index.crates.io:443"), ("OPTIONS", "*"),
    ("GET", "http://index.crates.io/se/rd/serde"), ("GET", "//index.crates.io/se/rd/serde"),
    ("GET", "index/se/rd/serde"), ("GET", ""), ("GET", "/"), ("GET", "/index"), ("GET", "/index/"),
    ("GET", "/index/config.json?x=1"), ("GET", "/index/config.json#f"), ("GET", "/index/config.json/"),
    ("GET", "/index/se/rd/serde?x"), ("GET", "/index/se/rd/serde/"), ("GET", "/index//se/rd/serde"),
    ("GET", "/index/se/rd/Serde"), ("GET", "/index/SE/RD/SERDE"),                   # index paths are lowercase
    ("GET", "/index/xx/yy/serde"), ("GET", "/index/1/serde"), ("GET", "/index/3/x/syn"),   # prefix must be the name's
    ("GET", "/index/se/rd/../../config.json"), ("GET", "/index/../crates/a/1.0.0/download"),
    ("GET", "/index/se/rd/ser%64e"), ("GET", "/index/se/rd/ser de"), ("GET", "/index/1/_"), ("GET", "/index/1/1"),
    ("GET", f"/index/aa/aa/{long_name}"), ("GET", "/index/se/rd/serdé"), ("GET", "/index/se/rd/serde\x00"),
    ("GET", "/index/se/rd/serde\r\nX: y"),
    ("GET", "/crates/serde/1.0.0"), ("GET", "/crates/serde/1.0.0/download/"), ("GET", "/crates/serde/1.0.0/download?x"),
    ("GET", "/crates/serde/1.0.0/readme"), ("GET", "/crates/serde/latest/download"), ("GET", "/crates/serde/1.0/download"),
    ("GET", "/crates/serde/01.0.0/download"), ("GET", "/crates/serde/1.0.0-/download"), ("GET", "/crates/serde/../1.0.0/download"),
    ("GET", "/crates/se%72de/1.0.0/download"), ("GET", "/crates/1serde/1.0.0/download"), ("GET", f"/crates/{long_name}/1.0.0/download"),
    ("GET", "/crates/serde/1.0.0-" + "a" * 70 + "/download"),
    ("GET", "/api/v1/crates"), ("GET", "/api/v1/crates/serde/1.0.0/download"), ("GET", "/me"), ("GET", "/crates"),
    ("GET", "/index/" + "a" * 300), ("GET", None),
]:
    why, r = cp.route(method, target)
    check(f"refused {method} {target!r}", why is not None and r is None, r and vars(r))
check("a refused method says so", cp.route("POST", "/index/1/a")[0] == "method not allowed")

# --- request headers: only the two cache validators go upstream; a body is refused ---
why, h = cp.request_headers([("Host", "evil"), ("User-Agent", "cargo/1.100"), ("Accept", "*/*"), ("Authorization", "Bearer x"),
                             ("Cookie", "c=1"), ("Accept-Encoding", "gzip"), ("cargo-protocol", "version=1"),
                             ("X-Forwarded-For", "1.2.3.4"), ("If-None-Match", '"abc"'), ("if-modified-since", "Sat, 01 Jan 2026 00:00:00 GMT")])
check("cargo's headers pass", why is None, why)
check("only the proxy's own headers and the validators", h is not None and set(h) == {"User-Agent", "Accept-Encoding", "Accept", "If-None-Match", "If-Modified-Since"}, h)
check("the proxy's user agent, not the guest's", h and h["User-Agent"] == cp.USER_AGENT)
check("identity encoding", h and h["Accept-Encoding"] == "identity")
check("validator passed as sent", h and h["If-None-Match"] == '"abc"')
for bad in ([("If-None-Match", "a\r\nX: y")], [("If-None-Match", "x" * 300)], [("If-None-Match", "café")], [("If-None-Match", "")],
            [("If-None-Match", "a"), ("if-none-match", "b")], [("If-Modified-Since", "a\x00")],
            [("Content-Length", "5")], [("Transfer-Encoding", "chunked")], [("content-length", "0"), ("transfer-encoding", "chunked")]):
    why, h = cp.request_headers(bad)
    check(f"headers refused {bad!r}", why is not None and h is None, h)
check("Content-Length: 0 is no body", cp.request_headers([("Content-Length", "0")])[0] is None)

# --- budget ---
b = cp.Budget(3, 100, 0)
check("budget admits up to the request limit", [b.admit() for _ in range(3)] == [None] * 3)
r = b.admit()
check("then 403", r is not None and r[0] == 403 and b.refused == 1, r)
b = cp.Budget(0, 100, 0)
b.charge(60)
check("room for what fits", b.room(40) and not b.room(41))
b.charge(40)
r = b.admit()
check("byte budget spent: 403", r is not None and r[0] == 403, r)
b = cp.Budget(0, 0, 2)
check("rate: two a minute", b.admit(now=0.0) is None and b.admit(now=1.0) is None)
r = b.admit(now=2.0)
check("rate: the third is 429", r is not None and r[0] == 429, r)
check("rate: the window moves", b.admit(now=61.0) is None)
check("unlimited budget", all(cp.Budget(0, 0, 0).admit() is None for _ in range(100)))

# --- index_path matches cargo's layout ---
check("index_path", [cp.index_path(n) for n in ("a", "ab", "abc", "abcd", "serde_json")] == ["/1/a", "/2/ab", "/3/a/abc", "/ab/cd/abcd", "/se/rd/serde_json"])


# --- the handler, end to end, against a fake upstream ---
class FakeResp:
    def __init__(self, status, headers, body, claim=None):
        self.status, self.headers, self.body, self.pos = status, dict(headers), body, 0
        if claim is not None:
            self.headers["Content-Length"] = str(claim)

    def getheader(self, name, default=None):
        return self.headers.get(name, default)

    def read(self, n=None):
        d = self.body[self.pos:] if n is None else self.body[self.pos:self.pos + n]
        self.pos += len(d)
        return d

    def isclosed(self):
        return self.pos >= len(self.body)


SEEN = []        # (host, method, path, headers) of every upstream request
ANSWERS = {}     # path -> FakeResp factory
CONNS = []


class FakeUpstream:
    def __init__(self, host, port, context=None, timeout=None):
        self.host = host
        CONNS.append(self)
        self.closed = False

    def request(self, method, path, headers=None):
        SEEN.append((self.host, method, path, dict(headers or {})))
        self.path = path

    def getresponse(self):
        f = ANSWERS.get(self.path)
        if f is None:
            return FakeResp(404, {"Content-Length": "9"}, b"NoSuchKey")
        return f()

    def close(self):
        self.closed = True


cp.UpstreamConnection = FakeUpstream
cp.LOG = open(os.devnull, "w")
tmp = tempfile.mkdtemp()
sock_path = os.path.join(tmp, "c.sock")
srv = cp.Server(sock_path, cp.Handler)
threading.Thread(target=srv.serve_forever, daemon=True).start()


class UnixHTTP(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(10)
        self.sock.connect(sock_path)


def get(path, headers=None, method="GET", body=None, conn=None):
    c = conn or UnixHTTP("proxy")
    c.request(method, path, body=body, headers=headers or {})
    r = c.getresponse()
    data = r.read()
    if conn is None:
        c.close()
    return r, data


def raw(request_bytes):
    """One raw request on a fresh connection; the status line's code, or None."""
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(10)
    s.connect(sock_path)
    s.sendall(request_bytes)
    data = b""
    try:
        while chunk := s.recv(65536):
            data += chunk
    except OSError:
        pass
    s.close()
    parts = data.split(b" ", 2)
    return int(parts[1]) if len(parts) > 2 and parts[1].isdigit() else None


def reset(max_requests=0, max_bytes=0, rpm=0):
    cp.BUDGET = cp.Budget(max_requests, max_bytes, rpm)
    SEEN.clear()


reset()
r, data = get("/index/config.json")
check("config.json answered here", r.status == 200 and json.loads(data) == {"dl": "http://127.0.0.1:8081/crates"} and not SEEN, (r.status, data, SEEN))

ANSWERS["/se/rd/serde"] = lambda: FakeResp(200, {"ETag": '"e1"', "Last-Modified": "Wed, 16 Sep 2026 17:36:12 GMT",
                                                 "Set-Cookie": "c=1", "Location": "https://evil.example/", "Server": "AmazonS3",
                                                 "Content-Type": "text/html"}, b'{"name":"serde"}\n', claim=17)
reset()
r, data = get("/index/se/rd/serde", {"If-None-Match": '"e0"', "Cookie": "c=1", "Authorization": "Bearer x", "User-Agent": "cargo"})
check("index entry relayed", r.status == 200 and data == b'{"name":"serde"}\n', (r.status, data))
check("index request went to the index host, path rebuilt", len(SEEN) == 1 and SEEN[0][:3] == (cp.INDEX_HOST, "GET", "/se/rd/serde"), SEEN)
check("upstream saw only the proxy's headers and the validator",
      SEEN and SEEN[0][3] == {"User-Agent": cp.USER_AGENT, "Accept-Encoding": "identity", "Accept": "*/*", "If-None-Match": '"e0"'}, SEEN)
names = {k.lower() for k, _ in r.getheaders()}
check("of the upstream's headers only the validators come back", names <= {"server", "date", "content-type", "content-length", "etag", "last-modified"}
      and r.getheader("ETag") == '"e1"' and r.getheader("Content-Type") == "text/plain" and "AmazonS3" not in (r.getheader("Server") or ""), sorted(r.getheaders()))
check("bytes charged", cp.BUDGET.bytes == 17 and cp.BUDGET.requests == 1, vars(cp.BUDGET))

ANSWERS["/crates/serde/1.0.219/download"] = lambda: FakeResp(200, {}, b"\x1f\x8b" + b"x" * 5000, claim=5002)
reset()
r, data = get("/crates/serde/1.0.219/download")
check("crate relayed from the download host", r.status == 200 and data == b"\x1f\x8b" + b"x" * 5000 and SEEN[0][:3] == (cp.CRATES_HOST, "GET", "/crates/serde/1.0.219/download"), (r.status, len(data), SEEN))

# Keep-alive: several requests on one guest connection reuse one upstream connection per host.
reset()
CONNS.clear()
c = UnixHTTP("proxy")
for _ in range(3):
    r, data = get("/index/se/rd/serde", conn=c)
r2, _ = get("/crates/serde/1.0.219/download", conn=c)
c.close()
check("keep-alive: three index requests, one upstream connection each host", r.status == 200 and r2.status == 200 and len(SEEN) == 4
      and [x.host for x in CONNS] == [cp.INDEX_HOST, cp.CRATES_HOST], [x.host for x in CONNS])

ANSWERS["/3/s/syn"] = lambda: FakeResp(304, {"ETag": '"e1"'}, b"")
reset()
r, data = get("/index/3/s/syn", {"If-None-Match": '"e1"'})
check("304 passed on without a body", r.status == 304 and data == b"" and r.getheader("ETag") == '"e1"', (r.status, data))
r, data = get("/index/no/pe/nope-nothing")
check("404 passed on, the upstream's page is not", r.status == 404 and data == b"not found\n", (r.status, data))

for status in (301, 302, 307, 401, 403, 500, 503):
    ANSWERS["/2/zz"] = lambda s=status: FakeResp(s, {"Location": "https://evil.example/x", "Content-Length": "4"}, b"page")
    r, data = get("/index/2/zz")
    check(f"upstream {status} becomes 502, nothing of it passed on", r.status == 502 and b"page" not in data and r.getheader("Location") is None, (r.status, data))

ANSWERS["/2/zz"] = lambda: FakeResp(200, {}, b"x", claim=cp.MAX_INDEX + 1)
r, data = get("/index/2/zz")
check("an index body over the cap is refused", r.status == 502 and b"cap" in data, (r.status, data))
ANSWERS["/crates/big/1.0.0/download"] = lambda: FakeResp(200, {}, b"x", claim=cp.MAX_CRATE + 1)
r, data = get("/crates/big/1.0.0/download")
check("a crate body over the cap is refused", r.status == 502, (r.status, data))
ANSWERS["/2/zz"] = lambda: FakeResp(200, {"ETag": "a\r\nSet-Cookie: x"}, b"ok", claim=2)
r, data = get("/index/2/zz")
check("a malformed upstream ETag is dropped", r.status == 200 and r.getheader("ETag") is None and r.getheader("Set-Cookie") is None, r.getheaders())
# No Content-Length from upstream: relayed until it ends, and the guest's connection closes there.
ANSWERS["/2/zz"] = lambda: FakeResp(200, {}, b"stream" * 100)
r, data = get("/index/2/zz")
check("a body without a length is relayed to its end", r.status == 200 and data == b"stream" * 100 and r.getheader("Connection") == "close", (r.status, len(data)))
# Upstream sends less than it promised: the guest must not get a complete-looking reply.
ANSWERS["/2/zz"] = lambda: FakeResp(200, {}, b"short", claim=50)
try:
    r, data = get("/index/2/zz")
    cut = len(data) < 50
except (http.client.IncompleteRead, ConnectionError):
    cut = True
check("a body cut short upstream is cut short for the guest", cut)

reset(max_requests=2)
codes = [get("/index/se/rd/serde")[0].status for _ in range(3)]
check("request budget: third request 403, not forwarded", codes == [200, 200, 403] and len(SEEN) == 2, (codes, len(SEEN)))
reset(max_requests=1)
get("/index/config.json")
get("/index/config.json")
check("config.json is not counted against the budget", get("/index/se/rd/serde")[0].status == 200)
reset(max_bytes=5010)
codes = [get("/crates/serde/1.0.219/download")[0].status for _ in range(2)]
check("download budget: a body that does not fit is refused", codes == [200, 403], codes)
reset(rpm=1)
codes = [get("/index/se/rd/serde")[0].status for _ in range(2)]
check("rate limit: 429", codes == [200, 429], codes)

reset()
for method in ("POST", "PUT", "DELETE", "PATCH", "OPTIONS"):
    r, _ = get("/index/se/rd/serde", method=method)
    check(f"{method} refused, nothing forwarded", r.status == 405 and not SEEN, (r.status, SEEN))
r, _ = get("/index/se/rd/serde", method="GET", body=b"hello")
check("GET with a body refused", r.status == 403 and not SEEN, (r.status, SEEN))
r, _ = get("/api/v1/crates?q=x")
check("a path off the allowlist refused", r.status == 403 and not SEEN, (r.status, SEEN))
check("absolute-form target refused", raw(b"GET http://index.crates.io/se/rd/serde HTTP/1.1\r\nHost: x\r\n\r\n") == 403 and not SEEN, SEEN)
check("CONNECT refused", raw(b"CONNECT index.crates.io:443 HTTP/1.1\r\nHost: x\r\n\r\n") in (405, 501) and not SEEN, SEEN)
# A refused request's body is never taken for a second request: the connection closes after the refusal.
check("request smuggled in a refused body is not served",
      raw(b"POST /index/1/a HTTP/1.1\r\nHost: x\r\nContent-Length: 44\r\n\r\nGET /index/se/rd/serde HTTP/1.1\r\nHost: x\r\n\r\n") == 405 and not SEEN, SEEN)
check("refusals counted", cp.BUDGET.refused >= 8 and cp.BUDGET.requests == 0, vars(cp.BUDGET))

srv.shutdown()
srv.server_close()
os.unlink(sock_path)
os.rmdir(tmp)
print("FAIL" if fails else "ok", f"({fails} failures)")
sys.exit(1 if fails else 0)
