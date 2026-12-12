#!/usr/bin/env python3
"""Host-side crates.io proxy for the Rust agent VM (AGENT_PROFILE=rust; HOWTO, "The Rust agent VM").

The guest has no network: its only channels out are vsock ports, each one a Unix socket on the host. This
proxy is the second of them (port 8081; the API proxy is 8080). It lets cargo in the guest read the crates.io
index and download published crates, and nothing else:

  GET /index/config.json                 answered here: {"dl": "<guest-url>/crates"}
  GET /index/<prefix>/<name>             -> https://index.crates.io/<prefix>/<name>
  GET /crates/<name>/<version>/download  -> https://static.crates.io/crates/<name>/<version>/download

The guest's cargo is pointed here by source replacement (/.cargo/config.toml in the image), so Cargo.lock
still names crates.io and cargo checks every crate against the sha256 its index entry lists.

What is checked. Method GET only; the path against the two shapes above and nothing looser (a crate name as
crates.io allows them, the index prefix cargo derives from that name, a semver version); no query string, no
request body. Of the guest's headers only If-None-Match and If-Modified-Since go upstream (cargo's cache
validators); the proxy sets Host, User-Agent and Accept-Encoding itself. The upstream host is one of two
constants, chosen by the path shape, never by anything the guest sent, and TLS is verified for that name.
Redirects are not followed. Of the upstream's reply the status (200, 304 or 404; anything else becomes 502),
ETag, Last-Modified and the body are passed on; a body over the size cap for its kind is refused.

What this does not make safe, and why it is opt-in. Inbound: every crate anyone has published is code the
agent can download, and cargo runs build scripts and proc macros at build time. That code runs inside the
guest's jail like anything else the agent writes; the VM, not this proxy, contains it. Outbound: a request
names a crate and a version, so the path is a channel the agent controls. crates.io's operators see it in
their logs; anyone else sees only the public download counts of crates they published themselves, which is
enough to leak data slowly, a few bits a request. The request budget bounds it; it does not close it.

No credential lives here: crates.io serves these two hosts without one.

Budget, per proxy process (one VM session); 0 means unlimited. Over budget: 403; over the rate: 429.
  --max-requests N   requests forwarded upstream (default 5000)
  --max-mb N         MiB of response bodies relayed (default 2048)
  --rpm N            requests per rolling minute (default 1200)
After startup the proxy confines itself with Landlock and a seccomp filter, as scripts/api-proxy.py does.

Usage: crates-proxy.py --listen /path/vsock.sock_8081
"""
import argparse
import http.client
import http.server
import json
import os
import re
import signal
import socket
import socketserver
import ssl
import sys
import threading
import time
from collections import deque

INDEX_HOST = "index.crates.io"
CRATES_HOST = "static.crates.io"
HOSTS = (INDEX_HOST, CRATES_HOST)
USER_AGENT = "supermax-agent-crates-proxy"
# Largest body relayed, by kind. An index file is one JSON line per published version of one crate (the
# largest are a few MiB); crates.io caps a .crate upload well below this.
MAX_INDEX = 32 << 20
MAX_CRATE = 128 << 20
MAX_TARGET = 256
MAX_LOG_LINE = 1024
PASS_STATUS = frozenset({200, 304, 404})
# crates.io's own rule for a crate name: ASCII, a letter first, then letters, digits, - and _, at most 64.
NAME = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,63}")
VERSION = re.compile(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?")
# A cache validator as an HTTP header value: printable ASCII, bounded.
VALIDATOR = re.compile(r"[\x20-\x7e]{1,256}")
VALIDATORS = {"if-none-match": "If-None-Match", "if-modified-since": "If-Modified-Since"}


class Route:
    def __init__(self, kind, host=None, path=None):
        self.kind, self.host, self.path = kind, host, path   # kind: "config", "index" or "crate"


def index_path(name):
    """Where the index keeps a crate, as cargo computes it from the (lowercase) name."""
    n = len(name)
    if n == 1:
        return f"/1/{name}"
    if n == 2:
        return f"/2/{name}"
    if n == 3:
        return f"/3/{name[0]}/{name}"
    return f"/{name[:2]}/{name[2:4]}/{name}"


def route(method, target):
    """(why, None) for a request that is refused, (None, Route) for one that is served. What goes upstream is
    built here from the checked name and version, never copied from target."""
    if method != "GET":
        return "method not allowed", None
    if not isinstance(target, str) or not target.isascii() or len(target) > MAX_TARGET or not target.startswith("/"):
        return "bad request target", None
    if target == "/index/config.json":
        return None, Route("config")
    parts = target.split("/")
    if parts[1] == "index" and len(parts) >= 4:
        name = parts[-1]
        if NAME.fullmatch(name) and name == name.lower() and target == "/index" + index_path(name):
            return None, Route("index", INDEX_HOST, index_path(name))
        return "not an index path", None
    if parts[1] == "crates" and len(parts) == 5 and parts[4] == "download":
        name, version = parts[2], parts[3]
        if NAME.fullmatch(name) and len(version) <= 64 and VERSION.fullmatch(version):
            return None, Route("crate", CRATES_HOST, f"/crates/{name}/{version}/download")
        return "not a crate download path", None
    return "not on the proxy allowlist", None


def request_headers(items):
    """(why, None) or (None, the headers to send upstream). items: the guest's (name, value) pairs."""
    out = {"User-Agent": USER_AGENT, "Accept-Encoding": "identity", "Accept": "*/*"}
    seen = set()
    for k, v in items:
        k = k.lower()
        if k == "transfer-encoding" or (k == "content-length" and v.strip() != "0"):
            return "a request body is not allowed", None
        if k in VALIDATORS:
            if k in seen or not VALIDATOR.fullmatch(v):
                return f"bad {k} header", None
            seen.add(k)
            out[VALIDATORS[k]] = v
    return None, out


class Budget:
    """Requests forwarded, bytes relayed and requests a minute, for this proxy process (one VM session)."""

    def __init__(self, max_requests, max_bytes, rpm):
        self.max_requests, self.max_bytes, self.rpm = max_requests, max_bytes, rpm
        self.requests = self.bytes = self.refused = 0
        self.recent = deque()
        self.lock = threading.Lock()

    def admit(self, now=None):
        """None when the request may go upstream (and is counted), else (status, message)."""
        now = time.monotonic() if now is None else now
        with self.lock:
            while self.recent and now - self.recent[0] >= 60:
                self.recent.popleft()
            if self.max_requests and self.requests >= self.max_requests:
                self.refused += 1
                return 403, f"request budget exhausted ({self.max_requests})"
            if self.max_bytes and self.bytes >= self.max_bytes:
                self.refused += 1
                return 403, f"download budget exhausted ({self.max_bytes >> 20} MiB)"
            if self.rpm and len(self.recent) >= self.rpm:
                self.refused += 1
                return 429, f"rate limit ({self.rpm}/min)"
            self.requests += 1
            self.recent.append(now)
            return None

    def room(self, n):
        """Whether n more body bytes fit the download budget."""
        with self.lock:
            return not self.max_bytes or self.bytes + n <= self.max_bytes

    def charge(self, n):
        with self.lock:
            self.bytes += n

    def note_refused(self):
        with self.lock:
            self.refused += 1

    def summary(self):
        return (f"session: {self.requests} requests forwarded, {self.bytes} bytes relayed, "
                f"{self.refused} refused")


BUDGET = Budget(0, 0, 0)
GUEST_URL = "http://127.0.0.1:8081"
# --upstream-addr HOST=IP: connect to these addresses instead of resolving HOST, still verifying TLS for
# HOST. The jail wrapper resolves both names once and lets this proxy's uid reach only those addresses on
# 443 (nftables), so the proxy needs no DNS and can't reach anything else.
ADDRS = {}
TLS = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
TLS.check_hostname = True
TLS.verify_mode = ssl.CERT_REQUIRED
TLS.load_default_certs()
TLS.minimum_version = ssl.TLSVersion.TLSv1_2
LOG = sys.stderr


class UpstreamConnection(http.client.HTTPSConnection):
    def connect(self):
        if not ADDRS:
            return super().connect()
        err = OSError(f"no pinned address for {self.host}")
        for ip in ADDRS.get(self.host, ()):
            raw = None
            try:
                raw = socket.create_connection((ip, self.port), self.timeout)
                self.sock = TLS.wrap_socket(raw, server_hostname=self.host)
                return
            except BaseException as e:
                # A failed handshake leaves raw open (wrap_socket doesn't close it on error).
                if raw is not None:
                    raw.close()
                if not isinstance(e, OSError):
                    raise
                err = e
        raise err


class LogLimit:
    """The guest decides how often the proxy logs (every refused request is a line), so the log is
    rate-limited (a burst of `burst`, then `rate` lines a second) and capped per session. Lines
    dropped are counted and reported; the startup lines and the session summary always get through."""

    def __init__(self, rate=2.0, burst=50, cap=5000):
        self.rate, self.burst, self.cap = rate, burst, cap
        self.tokens, self.last = float(burst), time.monotonic()
        self.written = self.dropped = 0
        self.lock = threading.Lock()

    def admit(self):
        with self.lock:
            now = time.monotonic()
            self.tokens = min(self.burst, self.tokens + (now - self.last) * self.rate)
            self.last = now
            if self.written >= self.cap or self.tokens < 1:
                self.dropped += 1
                return None
            self.tokens -= 1
            self.written += 1
            dropped, self.dropped = self.dropped, 0
            return dropped


LOG_LIMIT = LogLimit()


def printable(s):
    """Escape control characters: the guest chooses parts of every log line (method, path), and the log is
    shown on the owner's terminal, so no escape sequence may pass through."""
    return "".join(c if c.isprintable() else repr(c)[1:-1] for c in s)


def log(line, always=False):
    if len(line) > MAX_LOG_LINE:
        line = line[:MAX_LOG_LINE] + " ..."
    line = printable(line)
    stamp = time.strftime("%H:%M:%S ")
    if not always:
        dropped = LOG_LIMIT.admit()
        if dropped is None:
            return
        if dropped:
            LOG.write(f"{stamp}({dropped} log lines dropped by the rate limit)\n")
    LOG.write(stamp + line + "\n")
    LOG.flush()


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    # Idle limit on the guest side of a connection: one that sends nothing, or stops mid-request, is closed
    # instead of holding a thread.
    timeout = 30
    server_version = "supermax-agent-crates-proxy"
    sys_version = ""

    def setup(self):
        super().setup()
        self.up = {}   # host -> UpstreamConnection, kept for as long as this guest connection lives

    def finish(self):
        for c in self.up.values():
            c.close()
        super().finish()

    def address_string(self):  # AF_UNIX peers have no address
        return "vsock"

    def log_message(self, fmt, *args):  # replaced by log() lines below
        pass

    def reply(self, code, body=b"", ctype="text/plain", extra=(), close=False):
        self.send_response(code)
        for k, v in extra:
            self.send_header(k, v)
        if code != 304:
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
        if close:
            self.send_header("Connection", "close")
            self.close_connection = True
        self.end_headers()
        if code != 304:
            self.wfile.write(body)

    def deny(self, code, msg, counted=False):
        if not counted:
            BUDGET.note_refused()
        # Closed after every refusal: a request body this proxy never reads must not be taken for the next request.
        extra = (("Retry-After", "10"),) if code == 429 else ()
        self.reply(code, (msg + "\n").encode(), extra=extra, close=True)

    def upstream(self, r, headers):
        """Send the request, on this guest connection's upstream connection to r.host when one is open. A
        kept-alive connection the CDN has closed in the meantime fails on first use: once more on a new one."""
        for attempt in (0, 1):
            up = self.up.get(r.host)
            reused = up is not None
            if not reused:
                up = self.up[r.host] = UpstreamConnection(r.host, 443, context=TLS, timeout=60)
            try:
                up.request("GET", r.path, headers=headers)
                return up.getresponse()
            except (http.client.HTTPException, OSError):
                self.drop(r.host)
                if not reused or attempt:
                    raise

    def drop(self, host):
        up = self.up.pop(host, None)
        if up is not None:
            up.close()

    def handle_any(self):
        t0 = time.monotonic()
        shown = self.path[:MAX_TARGET]
        why, r = route(self.command, self.path)
        headers = None
        if not why:
            why, headers = request_headers(self.headers.items())
        if why:
            log(f"DENY  {self.command} {shown} ({why})")
            return self.deny(405 if why == "method not allowed" else 403, why)
        if r.kind == "config":
            return self.reply(200, json.dumps({"dl": GUEST_URL + "/crates"}).encode(), "application/json")
        refused = BUDGET.admit()
        if refused:
            code, msg = refused
            log(f"{'LIMIT' if code == 429 else 'DENY '} GET {shown} ({msg})")
            return self.deny(code, msg, counted=True)
        cap = MAX_INDEX if r.kind == "index" else MAX_CRATE
        status, sent = "-", 0
        try:
            resp = self.upstream(r, headers)
            status = resp.status
            if status not in PASS_STATUS:
                # A redirect, an error page: nothing of it reaches the guest.
                self.drop(r.host)
                return self.deny(502, f"upstream answered {status}", counted=True)
            keep = [(k, v) for k, v in ((n, resp.getheader(n)) for n in ("ETag", "Last-Modified"))
                    if v and VALIDATOR.fullmatch(v)]
            if status != 200:
                if resp.read(65536) and not resp.isclosed():   # a 404's page; more than that is not worth draining
                    self.drop(r.host)
                return self.reply(status, b"" if status == 304 else b"not found\n", extra=keep)
            clen = resp.getheader("Content-Length")
            known = clen is not None and clen.isascii() and clen.isdigit() and len(clen) <= 12
            n = int(clen) if known else None
            if (known and n > cap) or not BUDGET.room(n or 0):
                self.drop(r.host)
                msg = f"{r.kind} body of {n} bytes is over the {cap >> 20} MiB cap" if known and n > cap else "download budget exhausted"
                log(f"DENY  GET {shown} ({msg})")
                return self.deny(502 if known and n > cap else 403, msg, counted=True)
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream" if r.kind == "crate" else "text/plain")
            for k, v in keep:
                self.send_header(k, v)
            if known:
                self.send_header("Content-Length", str(n))
            else:   # no length from upstream: the body ends where the connection does
                self.send_header("Connection", "close")
                self.close_connection = True
            self.end_headers()
            while True:
                data = resp.read(min(65536, n - sent) if known else 65536)
                if not data:
                    break
                sent += len(data)
                if sent > cap:
                    raise OSError(f"{r.kind} body passed the {cap >> 20} MiB cap")
                BUDGET.charge(len(data))
                self.wfile.write(data)
            if known and sent != n:
                raise OSError(f"upstream sent {sent} of {n} bytes")
        except (BrokenPipeError, ConnectionResetError):
            status = f"{status} (guest hung up)"
            self.drop(r.host)
            self.close_connection = True
        except Exception as e:  # upstream failure, or a body cut short: the guest's connection ends here
            log(f"ERROR GET {shown}: {type(e).__name__}: {e}")
            self.drop(r.host)
            self.close_connection = True
            if status == "-":
                return self.deny(502, "upstream request failed", counted=True)
        log(f"ALLOW GET {shown} -> {status} {sent}B {time.monotonic() - t0:.1f}s")

    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = handle_any


class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    """One thread per connection, at most max_connections at a time: a connection over the limit is
    closed at once, so the guest can't make the proxy hold an unbounded number of threads."""
    daemon_threads = True
    max_connections = 16
    # Listen backlog: see scripts/api-proxy.py (Firecracker connects to this socket from its VMM thread).
    request_queue_size = 128

    def server_activate(self):
        super().server_activate()
        self.slots = threading.BoundedSemaphore(self.max_connections)
        self.refused = 0

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            self.refused += 1
            log(f"LIMIT connection closed: {self.max_connections} already open")
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self.slots.release()
            raise

    def handle_error(self, request, client_address):
        # One limited line instead of the default traceback, which a guest could trigger at will.
        e = sys.exc_info()[1]
        log(f"ERROR handler: {type(e).__name__}: {e}")

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()


# --- seccomp: begin (kept identical in scripts/api-proxy.py, console-filter.py and crates-proxy.py; ---
# --- tests/seccomp-test.py checks that) ---
# A host process that parses guest-controlled bytes gets a seccomp filter once it has set itself up. It
# is a denylist that answers EPERM, not an allowlist that kills: CPython with threads and TLS uses
# syscalls nobody wants to enumerate, and a miss must not take the console or the proxy down mid-run.
# What it removes is the kernel surface a compromised process would reach for next: exec, debugging other
# processes, namespaces and mounts, bpf, io_uring, userfaultfd, perf, keyrings, modules, kexec, terminal
# input injection (TIOCSTI). x86_64
# only, like the rest of the repo (Firecracker's release binaries are x86_64); anything else refuses to
# start rather than run unfiltered. Standard library only (ctypes): the scripts run under python3 -I.
SECCOMP_DENY_COMMON = {
    "execve": 59, "execveat": 322, "ptrace": 101, "process_vm_readv": 310, "process_vm_writev": 311,
    "process_madvise": 440, "pidfd_getfd": 438, "personality": 135,
    "unshare": 272, "setns": 308, "mount": 165, "umount2": 166, "pivot_root": 155, "chroot": 161,
    "fsopen": 430, "fsconfig": 431, "fsmount": 432, "fspick": 433, "move_mount": 429, "open_tree": 428,
    "open_tree_attr": 467, "mount_setattr": 442,
    "bpf": 321, "perf_event_open": 298, "userfaultfd": 323,
    "io_uring_setup": 425, "io_uring_enter": 426, "io_uring_register": 427,
    "keyctl": 250, "add_key": 248, "request_key": 249,
    "init_module": 175, "finit_module": 313, "delete_module": 176, "kexec_load": 246, "kexec_file_load": 320,
    "open_by_handle_at": 304, "name_to_handle_at": 303, "swapon": 167, "swapoff": 168, "reboot": 169,
    "acct": 163, "quotactl": 179,
}
_NR_CLONE, _NR_CLONE3, _NR_SOCKET, _NR_IOCTL = 56, 435, 41, 16
# ioctls that act on another process's input: TIOCSTI pushes bytes into a terminal's input queue (the
# console filter's stdout is the user's terminal, so that would type commands into their shell), and
# TIOCLINUX can do the same on a virtual console. Refused even where dev.tty.legacy_tiocsti=0.
_IOCTL_DENY = (0x5412, 0x541C)   # TIOCSTI, TIOCLINUX
# CLONE_NEWNS | NEWCGROUP | NEWUTS | NEWIPC | NEWUSER | NEWPID | NEWNET
_CLONE_NS = 0x00020000 | 0x02000000 | 0x04000000 | 0x08000000 | 0x10000000 | 0x20000000 | 0x40000000


def install_seccomp(extra_deny=(), socket_families=None, threads=True):
    """Load the filter into this process (all its threads). extra_deny: more syscall numbers to refuse.
    socket_families: the address families socket() may create (an empty tuple refuses socket() outright;
    None leaves it alone). threads=False refuses clone() too; otherwise clone() may make threads but no
    namespaces. clone3() answers ENOSYS, so glibc falls back to clone(), whose flags a filter can read.
    Raises OSError if the filter could not be loaded: callers stop rather than run without it."""
    import ctypes
    import struct

    if os.uname().machine != "x86_64":
        raise OSError(f"seccomp filter: x86_64 only, not {os.uname().machine}")
    LD, JEQ, JGE, JSET, RET = 0x20, 0x15, 0x35, 0x45, 0x06   # BPF_LD|W|ABS, BPF_JMP|{JEQ,JGE,JSET}|K, BPF_RET|K
    KILL, ALLOW = 0x80000000, 0x7FFF0000                      # SECCOMP_RET_KILL_PROCESS, SECCOMP_RET_ALLOW
    EPERM, ENOSYS = 0x00050000 | 1, 0x00050000 | 38           # SECCOMP_RET_ERRNO | errno
    prog = [
        (LD, 0, 0, 4), (JEQ, 1, 0, 0xC000003E), (RET, 0, 0, KILL),   # arch must be AUDIT_ARCH_X86_64
        (LD, 0, 0, 0), (JGE, 0, 1, 0x40000000), (RET, 0, 0, KILL),   # no x32 numbers past the denylist
    ]
    for nr in sorted(set(SECCOMP_DENY_COMMON.values()) | set(extra_deny)):
        prog += [(JEQ, 0, 1, nr), (RET, 0, 0, EPERM)]
    prog += [(JEQ, 0, 1, _NR_CLONE3), (RET, 0, 0, ENOSYS)]
    # ioctl: args[1] low word (offset 24) is the request
    prog += [(JEQ, 0, len(_IOCTL_DENY) + 3, _NR_IOCTL), (LD, 0, 0, 24)]
    prog += [(JEQ, len(_IOCTL_DENY) - i, 0, c) for i, c in enumerate(_IOCTL_DENY)]
    prog += [(RET, 0, 0, ALLOW), (RET, 0, 0, EPERM)]
    if threads:   # args[0] low word (offset 16): the flags
        prog += [(JEQ, 0, 4, _NR_CLONE), (LD, 0, 0, 16), (JSET, 0, 1, _CLONE_NS), (RET, 0, 0, EPERM), (RET, 0, 0, ALLOW)]
    else:
        prog += [(JEQ, 0, 1, _NR_CLONE), (RET, 0, 0, EPERM)]
    if socket_families is not None:
        fams = list(socket_families)
        prog += [(JEQ, 0, len(fams) + 3, _NR_SOCKET), (LD, 0, 0, 16)]
        prog += [(JEQ, len(fams) - i, 0, f) for i, f in enumerate(fams)]
        prog += [(RET, 0, 0, EPERM), (RET, 0, 0, ALLOW)]
    prog.append((RET, 0, 0, ALLOW))

    buf = ctypes.create_string_buffer(b"".join(struct.pack("<HBBI", *i) for i in prog))

    class SockFprog(ctypes.Structure):
        _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]

    fprog = SockFprog(len(prog), ctypes.addressof(buf))
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    libc.prctl.restype = ctypes.c_int
    # PR_SET_NO_NEW_PRIVS: required to load a filter without CAP_SYS_ADMIN, and nothing here needs privs.
    if libc.prctl(38, ctypes.c_ulong(1), ctypes.c_ulong(0), ctypes.c_ulong(0), ctypes.c_ulong(0)) != 0:
        raise OSError(ctypes.get_errno(), "prctl(PR_SET_NO_NEW_PRIVS)")
    # seccomp(SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, &prog): every thread, or none.
    rc = libc.syscall(ctypes.c_long(317), ctypes.c_long(1), ctypes.c_long(1), ctypes.byref(fprog))
    if rc != 0:
        raise OSError(ctypes.get_errno(), f"seccomp(SECCOMP_SET_MODE_FILTER) returned {rc}")
# --- seccomp: end ---


# Files the resolver and NSS read after confinement (the unjailed proxy resolves the two names per connection).
RESOLVER_FILES = ("/etc/resolv.conf", "/etc/hosts", "/etc/nsswitch.conf", "/etc/host.conf", "/etc/gai.conf",
                  "/etc/services", "/etc/localtime")


def install_landlock(remove_in=(), required=True, connect_ports=None):
    """Confine this process with Landlock: it may read the interpreter, the libraries and /etc (certificates,
    resolver, NSS) and nothing else on disk, write nowhere, delete files only in the directories named in
    remove_in (its own socket), and (Landlock ABI 6+) neither connect to abstract unix sockets of other
    processes nor signal them. Without it a compromised proxy reads every world-readable file on the host and
    reaches host abstract sockets, which have no permission check. connect_ports (Landlock ABI 4+): the only
    TCP ports it may connect to, and it may bind none; None leaves TCP alone. The jail's nftables rule already
    limits the proxy's uid to the two hosts' addresses, but the unjailed proxy has no such rule, and without this a
    compromised one reaches every TCP service on the host's loopback and network. Returns the ABI used;
    raises OSError if it can't be applied and required is set, else returns 0."""
    import ctypes
    import ssl
    import struct

    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long

    def sc(nr, *args):
        r = libc.syscall(ctypes.c_long(nr), *[ctypes.c_long(a) if isinstance(a, int) else a for a in args])
        if r < 0:
            raise OSError(ctypes.get_errno(), os.strerror(ctypes.get_errno()))
        return r

    NR_CREATE, NR_ADD, NR_RESTRICT = 444, 445, 446   # x86_64
    try:
        abi = sc(NR_CREATE, 0, 0, 1)                  # LANDLOCK_CREATE_RULESET_VERSION
        if abi < 1:
            raise OSError(0, "landlock ABI 0")
        # Filesystem rights by ABI: 0-12 always, REFER (2), TRUNCATE (3), IOCTL_DEV (5).
        fs = 0x1FFF | (1 << 13 if abi >= 2 else 0) | (1 << 14 if abi >= 3 else 0) | (1 << 15 if abi >= 5 else 0)
        scoped = 0x3 if abi >= 6 else 0               # abstract unix sockets, signals
        net = 0x3 if abi >= 4 and connect_ports is not None else 0   # BIND_TCP | CONNECT_TCP
        size = 24 if abi >= 6 else 16 if abi >= 4 else 8
        attr = ctypes.create_string_buffer(struct.pack("<QQQ", fs, net, scoped)[:size])
        rs = sc(NR_CREATE, ctypes.addressof(attr), size, 0)
    except OSError as e:
        if required:
            raise OSError(e.errno, f"landlock unavailable: {e.strerror}")
        return 0
    READ, FILE_BITS, REMOVE_FILE = 0x1 | 0x4 | 0x8, 0x1 | 0x2 | 0x4 | (1 << 14) | (1 << 15), 0x20
    paths = {}   # path -> access

    def allow(p, access):
        if p and os.path.exists(p):
            paths[p] = paths.get(p, 0) | access

    for p in ("/usr", "/lib", "/lib64", "/bin", "/sbin", "/etc", sys.prefix, sys.base_prefix, sys.exec_prefix):
        allow(p, READ)
    vp = ssl.get_default_verify_paths()
    # Landlock checks the file a path resolves to, not the path: a symlink out of the trees above is denied.
    # On systemd-resolved hosts /etc/resolv.conf is one (-> /run/systemd/resolve/stub-resolv.conf), and
    # without its target glibc falls back to 127.0.0.1:53 and every lookup fails. So allow where each of
    # these really lives. The directory, not the file: a rule on a file is bound to its inode, and resolved
    # (like a CA bundle update) replaces the file by rename.
    for p in (vp.cafile, vp.capath, vp.openssl_cafile, vp.openssl_capath) + RESOLVER_FILES:
        if p and os.path.exists(p):
            for q in {p, os.path.realpath(p)}:
                allow(q if os.path.isdir(q) else os.path.dirname(q), READ)
    allow("/dev/null", 0x2 | 0x4)
    allow("/dev/urandom", 0x4)
    for p in remove_in:
        allow(p, REMOVE_FILE)
    try:
        for p, access in paths.items():
            fd = os.open(p, os.O_PATH | os.O_CLOEXEC)
            try:
                if not os.path.isdir(p):
                    access &= FILE_BITS & fs
                sc(NR_ADD, rs, 1, ctypes.create_string_buffer(struct.pack("<Qi", access, fd)), 0)   # PATH_BENEATH
            finally:
                os.close(fd)
        for port in (connect_ports or ()) if net else ():
            sc(NR_ADD, rs, 2, ctypes.create_string_buffer(struct.pack("<QQ", 0x2, port)), 0)   # NET_PORT, CONNECT_TCP
        if libc.prctl(38, ctypes.c_ulong(1), ctypes.c_ulong(0), ctypes.c_ulong(0), ctypes.c_ulong(0)) != 0:
            raise OSError(ctypes.get_errno(), "prctl(PR_SET_NO_NEW_PRIVS)")
        sc(NR_RESTRICT, rs, 0)
    except OSError as e:
        if required:
            raise OSError(e.errno, f"landlock: {e.strerror}")
        return 0
    finally:
        os.close(rs)
    return abi


def main():
    global LOG, BUDGET, GUEST_URL
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--listen", required=True, help="Unix socket path (<vsock uds_path>_<port>)")
    ap.add_argument("--guest-url", default=GUEST_URL, help=f"where the guest reaches this proxy (default {GUEST_URL})")
    ap.add_argument("--log", help="append request log here as well as stderr")
    ap.add_argument("--max-requests", type=int, default=5000)
    ap.add_argument("--max-mb", type=int, default=2048)
    ap.add_argument("--rpm", type=int, default=1200)
    ap.add_argument("--max-connections", type=int, default=16, help="concurrent guest connections (default 16)")
    ap.add_argument("--idle-timeout", type=float, default=30, help="seconds a guest connection may sit idle (default 30)")
    ap.add_argument("--landlock", choices=("auto", "require", "off"), default="auto",
                    help="confine the proxy's filesystem and abstract-socket reach after startup; auto uses it when the kernel has it, require stops without it")
    ap.add_argument("--max-log-lines", type=int, default=5000, help="log lines per session before the log stops (default 5000)")
    ap.add_argument("--upstream-addr", action="append", default=[], metavar="HOST=IP",
                    help=f"an IP address for one of {', '.join(HOSTS)} (repeatable); default: resolve the names")
    a = ap.parse_args()
    if not re.fullmatch(r"http://127\.0\.0\.1:[1-9][0-9]{0,4}", a.guest_url):
        sys.exit("crates-proxy: --guest-url must be http://127.0.0.1:<port>")
    GUEST_URL = a.guest_url
    for item in a.upstream_addr:
        host, _, ip = item.partition("=")
        if host not in HOSTS or not re.fullmatch(r"[0-9]{1,3}(\.[0-9]{1,3}){3}", ip):
            sys.exit(f"crates-proxy: --upstream-addr takes HOST=IPv4 with HOST one of {', '.join(HOSTS)}, not {item!r}")
        ADDRS.setdefault(host, []).append(ip)
    if ADDRS and set(ADDRS) != set(HOSTS):
        sys.exit(f"crates-proxy: --upstream-addr given for some hosts only; need both of {', '.join(HOSTS)}")
    BUDGET = Budget(max(0, a.max_requests), max(0, a.max_mb) << 20, max(0, a.rpm))
    Server.max_connections = max(1, a.max_connections)
    Handler.timeout = a.idle_timeout
    LOG_LIMIT.cap = a.max_log_lines
    if a.log:
        LOG = Tee(sys.stderr, open(a.log, "a"))

    try:
        os.unlink(a.listen)
    except FileNotFoundError:
        pass
    old = os.umask(0o077)
    srv = Server(a.listen, Handler)
    os.umask(old)
    log(f"crates-proxy: {a.listen} -> https://{INDEX_HOST} (index), https://{CRATES_HOST} (crate downloads); GET only", always=True)
    if ADDRS:
        log("upstream: " + "; ".join(f"{h} pinned to {', '.join(ADDRS[h])}" for h in HOSTS) + " (no DNS)", always=True)
    log(f"budget: requests {a.max_requests or 'unlimited'}, {a.max_mb or 'unlimited'} MiB, {a.rpm or 'unlimited'}/min; "
        f"limits: {Server.max_connections} connections, {a.idle_timeout:g}s idle timeout, {a.max_log_lines} log lines", always=True)

    def unbind():   # a socket file left behind reads as "the proxy started" to whoever waits for it
        srv.server_close()
        try:
            os.unlink(a.listen)
        except OSError:
            pass

    if a.landlock != "off":
        try:
            # TCP: the two hosts on 443. Unpinned, glibc's resolver also retries a truncated answer over TCP 53.
            ports = (443,) if ADDRS else (443, 53)
            abi = install_landlock(remove_in=(os.path.dirname(os.path.abspath(a.listen)),), required=a.landlock == "require",
                                   connect_ports=ports)
        except OSError as e:
            unbind()
            sys.exit(f"crates-proxy: {e}; not running without Landlock (--landlock require)")
        log(f"landlock: ABI {abi} (reads: interpreter, libraries, /etc; no writes; "
            f"{'TCP connect to ' + '/'.join(map(str, ports)) + ' only, no TCP bind' if abi >= 4 else 'TCP not limited before ABI 4'}; "
            f"{'abstract sockets and signals scoped' if abi >= 6 else 'no scoping before ABI 6'})" if abi
            else "landlock: not available on this kernel, running without it", always=True)
    # As in api-proxy.py: with pinned addresses nothing resolves a name, so no AF_UNIX socket is needed once
    # the listener is bound; socketpair (53) is refused either way.
    try:
        fams = (socket.AF_INET, socket.AF_INET6) if ADDRS else (socket.AF_UNIX, socket.AF_INET, socket.AF_INET6)
        install_seccomp(extra_deny=(53,), socket_families=fams)
    except OSError as e:
        unbind()
        sys.exit(f"crates-proxy: {e}; not running without the seccomp filter")
    log("seccomp: filter loaded", always=True)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))  # run-agent.sh stops the proxy with TERM
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        dropped = LOG_LIMIT.dropped
        log(BUDGET.summary() + f", {getattr(srv, 'refused', 0)} connections over the limit"
            + (f", {dropped} log lines dropped" if dropped else ""), always=True)
        srv.server_close()
        try:
            os.unlink(a.listen)
        except FileNotFoundError:
            pass


class Tee:
    def __init__(self, *fs):
        self.fs = fs

    def write(self, s):
        for f in self.fs:
            f.write(s)

    def flush(self):
        for f in self.fs:
            f.flush()


if __name__ == "__main__":
    main()
