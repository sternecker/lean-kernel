#!/usr/bin/env python3
"""Host-side API proxy for the agent VM (NOTES: "Credentials without a separate gateway").

Listens on a Unix socket: Firecracker turns a guest connection to vsock CID 2 port P into a
connection to <uds_path>_P on the host. Takes plain HTTP from the guest, keeps only allowlisted
headers (no credential the guest sent survives), adds the real one, and forwards to
https://api.anthropic.com over verified TLS. Only allowlisted method+path pairs are forwarded, only with
the pinned anthropic-version and with the dangerous anthropic-beta families refused (upstream_headers), and
only bodies that can't make Anthropic's servers fetch anything (body_policy: allowlisted top-level fields,
client tools only, inline content sources only); everything else gets a 403 and a DENY log line.
Responses are relayed as they arrive (Claude streams server-sent events).

The credential is read from a file at startup and exists only in this process:
  --token-file FILE    Claude subscription OAuth token (from `claude setup-token`), sent as Bearer.
  --token-fd N         the same token, read from an inherited fd (the jail wrapper pipes it in, so
                       the proxy's own user never needs access to the file).
A request body that carries the guest's placeholder credential (CANARY) is forwarded, logged as a CANARY
line and counted in the session summary: detection of an agent reading its credential into the
conversation, not a wall.
Headers and bodies are never logged; one line per request: verdict, method, path, status, bytes, time,
and for messages the tokens used and the running totals. Guest-chosen text in a refusal (a field name, a
source type, a model) is cut to 64 characters, and every log line to MAX_LOG_LINE, so the guest can't
grow the host log by bytes the way the line cap and rate limit stop it growing by lines.

Budget, per proxy process (one VM session); 0 means unlimited. Over budget: 403 proxy_budget_exhausted
(429 while only the reservations of requests still in flight reach the limit).
Over the rate: 429 with Retry-After, which Claude Code backs off on. Totals are counted from the usage
the API reports. Requests in flight reserve an estimate (body size, max_tokens) against the token budgets until
they finish, so concurrent requests count against each other and a budget is overshot by at most the one request
that crossed it; a stream cut off before its final count is charged the max_tokens it asked for, unless the API
ended it with an error event (overloaded_error and the like), which is charged what it had streamed. Request bodies
in memory are capped too (--max-inflight-bytes). After startup the proxy confines itself with Landlock (reads:
interpreter, libraries, /etc; no writes; no abstract unix sockets; TCP connects to port 443 only, plus 53 when
it resolves the name itself; no TCP bind) and, with pinned upstream addresses, may create no AF_UNIX socket.
  --max-requests N       requests forwarded (default 500)
  --max-input-tokens N   input tokens, cache reads and writes included (default 50,000,000)
  --max-output-tokens N  output tokens (default 1,000,000)
  --rpm N                requests per rolling minute (default 60)
  --models LIST          comma-separated allowed models, trailing * is a prefix (default: any)
  --block-types MODE     a content block type not in ALLOW_BLOCKS: log (default) forwards it and logs a NOTE
                         line; enforce refuses it. See ALLOW_BLOCKS for why log is the default.

Usage: api-proxy.py --listen /path/vsock.sock_8080 --token-file ~/.config/supermax/oauth-token
"""
import argparse
import base64
import http.client
import http.server
import json
import signal
import threading
from collections import deque
import os
import socket
import socketserver
import ssl
import sys
import time

UPSTREAM = "api.anthropic.com"
ALLOW = {
    ("POST", "/v1/messages"),
    ("POST", "/v1/messages/count_tokens"),
}
ALLOWED_QUERIES = frozenset({"", "beta=true"})
OAUTH_BETA = "oauth-2025-04-20"
HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer",
       "transfer-encoding", "upgrade", "host", "content-length"}
MAX_BODY = 32 << 20
# Request headers are an allowlist too. anthropic-version and anthropic-beta decide what the body's fields
# mean, so a body check that ignored them would be checking the wrong request: they are checked here, and
# everything not named (x-stainless-*, x-claude-code-session-id, anthropic-dangerous-direct-browser-access,
# cookies, credentials, ...) is dropped. Names are matched case-insensitively and every repeat is seen.
# Not content-type: it says how the body's bytes are to be read (a charset parameter, another media type),
# and the body that goes upstream is the proxy's own re-encoding (canonical(): ASCII JSON), so the proxy
# states its type itself (CONTENT_TYPE) whatever the guest sent. A guest "application/json; charset=utf-7"
# passed through would ask the server to decode +ACI- inside a checked string as a quote.
FORWARD_HEADERS = frozenset({"accept", "user-agent", "x-app"})
CONTENT_TYPE = "application/json"
ANTHROPIC_VERSION = "2023-06-01"
# anthropic-beta values are a DENYLIST, not an allowlist. The body policy (ALLOW_FIELDS, client tools
# only, inline sources only) is the real wall: a beta header does nothing on its own -- it only changes
# what some request field means, and body_policy already gates every field that could carry a fetch. The
# web-search beta is inert without a web_search tool (refused by _tool_why); mcp-servers without the
# mcp_servers field (refused by ALLOW_FIELDS); a server-state beta without its thread/diagnostics field
# (also out of ALLOW_FIELDS). So any beta is forwarded EXCEPT the families below, which are worth refusing
# at the header too. Matched by name STEM (prefix), case-insensitively (the value is lowercased before the
# check, so Web-Search-... is refused too), so a date bump of one of these stays refused. A refused
# beta gets a 403 naming it (which the guest's Claude Code shows as a login/auth error, then stops).
DENY_BETA_PREFIXES = (
    # Server reaches out or runs things -- would turn the API into a route to arbitrary hosts. The matching
    # body (a server tool, the mcp_servers/container field, a url/file source) is refused by body_policy too.
    "web-search-", "web-fetch-", "code-execution-", "computer-use-",
    "mcp-servers-", "mcp-client-", "mcp-tunnels-", "files-api-", "skills-", "environments-", "ccr-byoc-",
    "advisor-tool-",
    # Names stored server-side state by id, which nothing ties to this session (a message id from another
    # session on the account would be read back). The matching fields (thread, diagnostics) are out of
    # ALLOW_FIELDS too.
    "message-threads-", "cache-diagnosis-",
    # Costs more per token than the budget counts. fast-mode's speed field is out of ALLOW_FIELDS too;
    # context-1m is mostly beta-driven, so a date bump could slip past and bill at the 1M rate -- a cost
    # risk, not an egress one.
    "context-1m-", "fast-mode-", "cache-keepalive-",
)
# Anything that makes Anthropic's servers reach out on the agent's behalf turns the API into a route
# to arbitrary hosts (a URL with data in its query string): server tools (web fetch/search, code
# execution, ...), remote MCP servers, containers, and content blocks whose source is a URL or an
# uploaded file. What is an allowlist, so that something added to the API later is refused until someone reads
# what it does and adds it: top-level fields (ALLOW_FIELDS), tool types (_tool_why) and source types
# (ALLOW_SOURCES). A refusal names the field in the DENY line. Content block types are checked against
# ALLOW_BLOCKS, which only refuses with --block-types enforce (see there). Below the top level nothing else is
# an allowlist: _walk looks for the shapes it knows (a "source", a tool definition), so a new block type that
# names something to fetch in a field of its own is caught by ALLOW_BLOCKS or not at all.
#
# Top-level request fields that are forwarded. Anything else (mcp_servers, container, ...) is a 403.
# The second group is what the pinned Claude Code (VERSION: CLAUDE_CODE_VERSION) adds to its request
# body, read from its request builder: safeguards = [{type, classifier_context}] for Anthropic's
# safety classifiers; cache_control. Neither names something for the server to fetch. Not speed: "fast"
# is priced per token above what the budget counts (fast-mode beta). Not thread or diagnostics: both carry
# a previous_message_id, a reference to stored server-side state (see the betas below). The pinned version
# sends none of the three by default. On a Claude Code bump, recheck them (HOWTO, "Bump").
ALLOW_FIELDS = frozenset({
    "model", "messages", "system", "max_tokens", "metadata", "stop_sequences", "stream",
    "temperature", "top_k", "top_p", "tools", "tool_choice", "thinking", "service_tier",
    "context_management", "output_format", "output_config",
    "safeguards", "cache_control",
})
# Content block "source" types that carry their data inline. Not "url" (the server fetches it) and not
# "file" (a Files API upload, which this proxy never allows the agent to make or reference).
ALLOW_SOURCES = frozenset({"base64", "text", "content"})
# Content block types (the items of "system", of each message's "content", and of a "content" or
# "tool_changes" list inside one of those): the ones whose fields this file has read. Each carries its data
# inline, or is covered by a rule above (image/document/search_result: ALLOW_SOURCES; tool_addition/removal:
# _walk; tool_use: its input is the agent's own JSON).
#
# This list was NOT traced against a live session of the pinned Claude Code, unlike jail-exec's syscalls: the
# binary also names block types whose request shape was not confirmed (fallback, connector_text, ...). So the
# default, --block-types log, forwards a request with an unlisted type and logs a NOTE line naming it (and the
# session summary lists every one seen); --block-types enforce refuses it with a 403. Run a real session, read
# the NOTE lines, add what belongs here after reading what the block does, then enforce (AGENT_BLOCK_TYPES=enforce,
# HOWTO "Bump"). On a Claude Code bump, do it again.
ALLOW_BLOCKS = frozenset({
    "text", "image", "document", "tool_use", "tool_result", "thinking", "redacted_thinking", "search_result",
    "tool_reference", "tool_addition", "tool_removal", "compaction",
})
BLOCK_TYPES = "log"   # main() sets it from --block-types
MAX_DEPTH = 64
MAX_LOG_LINE = 1024
# The guest's placeholder credential: scripts/mkrootfs-agent.sh sets CLAUDE_CODE_OAUTH_TOKEN to it, and
# tests/api-proxy-test.py checks the two match. Claude Code sends it in a header, which upstream_headers
# drops. Nothing legitimate puts it in a request BODY: if it is there, the agent read its own credential
# (its environment, /proc/self/environ) into the conversation, which is the first thing a prompt injection
# hunting for secrets does. The proxy can't keep prompt content from reaching the API (README, "Does not
# defend"), so this is a tripwire, not a wall: the request is forwarded (the placeholder is worth nothing,
# and refusing would only break the session), and the hit is logged and counted (canary_check).
# Matched as text, case-insensitively, in the bytes the guest sent and in the re-encoded body (so a JSON
# \u escape doesn't hide it), and as base64 (standard or URL-safe) at any alignment. Hex, a split across
# messages or any other encoding gets past: it catches a careless injection, not a careful one.
CANARY = "placeholder-real-token-is-added-by-the-host-proxy"


def _b64_cores(raw):
    """The part of base64(raw) that doesn't depend on the bytes around raw, for each of the three
    alignments raw can start at: the first and last 4-character groups also encode neighbouring bytes
    (or padding), so they are dropped. Standard and URL-safe alphabets both."""
    out = set()
    for i in range(3):
        core = base64.b64encode(b"\0" * i + raw)[4:-4]
        out.add(core)
        out.add(core.translate(bytes.maketrans(b"+/", b"-_")))
    return frozenset(out)


CANARY_TEXT = CANARY.lower().encode()
CANARY_B64 = _b64_cores(CANARY.encode())


def _short(v, n=64):
    """repr of a guest-chosen value, cut to n characters: it ends up in a log line and in the 403 body,
    and a 32 MB field name must not become a 32 MB line of either."""
    s = repr(v)
    return s if len(s) <= n else s[:n] + "..."


def _tool_why(t):
    """Client tools, which the agent runs itself, have no "type" (or "custom"); server tools all do."""
    typ = t.get("type") if isinstance(t, dict) else "?"
    if typ not in (None, "custom"):
        return f"server tool {_short(typ)} not allowed"
    return None


# Where a JSON Schema legitimately appears: a client tool definition's "input_schema", and the "schema" of
# an output format. A schema may describe a property called "source" with a "type", and the server never
# fetches anything from one, so those two subtrees are not walked. The same key anywhere else (say inside
# a content block) is walked like everything else. _walk tracks where it is with `kind`:
#   "tools"         the top-level tools list (its items are "tool")
#   "tool"          a tool definition: skip its input_schema
#   "output_config" skip nothing, but its "format" is a "format"
#   "format"        an output format: skip its schema
_TOP_KINDS = {"tools": "tools", "output_format": "format", "output_config": "output_config"}
_SCHEMA_KEY = {"tool": "input_schema", "format": "schema"}


def _child_kind(kind, v, k):
    if kind == "top":
        return _TOP_KINDS.get(k)
    if kind == "output_config" and k == "format":
        return "format"
    # A tool added mid-conversation: tool_definition carries a full definition.
    if kind is None and v.get("type") == "tool_definition" and k == "definition":
        return "tool"
    return None


def _walk(v, depth=0, kind="top"):
    """Return a reason if anything nested in v points the server at something to fetch. kind says
    which schema-bearing place v is (see above); the caller passes the request itself as "top"."""
    if depth > MAX_DEPTH:
        return "body nested too deeply"
    if isinstance(v, list):
        for x in v:
            why = _walk(x, depth + 1, "tool" if kind == "tools" else None)
            if why:
                return why
    elif isinstance(v, dict):
        src = v.get("source")
        if isinstance(src, dict) and src.get("type") not in ALLOW_SOURCES:
            return f"content source type {_short(src.get('type'))} not allowed"
        # A tool added inside the conversation (mid-conversation tool changes: a tool_addition block in a
        # message, or in a compaction block's tool_changes) is held to the same rule as the top-level tools
        # list. The tool is a definition or a reference by name; any other shape is refused, so a server
        # tool can't be put there bare or under a wrapper this check doesn't know.
        if v.get("type") in ("tool_addition", "tool_removal"):
            t = v.get("tool")
            tkind = t.get("type") if isinstance(t, dict) else None
            if tkind not in ("tool_definition", "tool_reference"):
                return f"{v['type']} of {_short(tkind)} not allowed"
        if v.get("type") == "tool_definition":
            why = _tool_why(v.get("definition"))
            if why:
                return why
        # A tool call's arguments are the agent's own JSON, not content blocks: a parameter that
        # happens to be called "source" there means nothing to the server. Schemas likewise, in the
        # two places _walk's comment names.
        skip = "input" if v.get("type") in ("tool_use", "server_tool_use") else _SCHEMA_KEY.get(kind)
        for k, x in v.items():
            if k == skip:
                continue
            why = _walk(x, depth + 1, _child_kind(kind, v, k))
            if why:
                return why
    return None


def unlisted_blocks(req):
    """The content block types in req that are not in ALLOW_BLOCKS, sorted, each once (as _short text: a
    block with no type shows as None). It reads no subtree _walk skips (a tool_use's input, a tool
    definition's input_schema): those are the agent's own JSON or a schema, where a "content" list is
    not a list of blocks, and _walk's depth limit does not cover them. On a request _walk has passed the
    depth is therefore bounded; anything deeper is named as "nested too deeply", never read past."""
    odd = set()

    def blocks(items, depth):
        for b in items:
            if not isinstance(b, dict):
                continue   # a bare string where a block could be: nothing to name
            t = b.get("type")
            if not isinstance(t, str) or t not in ALLOW_BLOCKS:
                odd.add(_short(t))
            inside(b, depth + 1, None)

    # Block lists nested in a block: tool_result.content, source.content, tool_changes. kind and the
    # skipped key are _walk's (the dict branch there), so the two read the same subtrees.
    def inside(v, depth, kind):
        if depth > MAX_DEPTH:
            odd.add("nested too deeply")   # unquoted: a guest-chosen type is a repr, so it can't spell this
            return
        if isinstance(v, dict):
            skip = "input" if v.get("type") in ("tool_use", "server_tool_use") else _SCHEMA_KEY.get(kind)
            for k, x in v.items():
                if k == skip:
                    continue
                if k in ("content", "tool_changes") and isinstance(x, list):
                    blocks(x, depth + 1)
                else:
                    inside(x, depth + 1, _child_kind(kind, v, k))
        elif isinstance(v, list):
            for x in v:
                inside(x, depth + 1, None)

    if isinstance(req.get("system"), list):
        blocks(req["system"], 0)
    for m in req.get("messages") if isinstance(req.get("messages"), list) else ():
        if isinstance(m, dict) and isinstance(m.get("content"), list):
            blocks(m["content"], 0)
    return sorted(odd)


class UnlistedBlocks:
    """Every unlisted block type seen this session (at most 32 names), for the summary: the list to read
    before turning --block-types enforce on."""

    def __init__(self):
        self.seen, self.lock = set(), threading.Lock()

    def add(self, types):
        with self.lock:
            for t in types:
                if len(self.seen) < 32:
                    self.seen.add(t)


UNLISTED = UnlistedBlocks()


class DuplicateKey(ValueError):
    pass


def _no_duplicates(pairs):
    # Python keeps the last copy of a repeated key; another parser may keep the first. A body that
    # means one thing here and another upstream would get past every check below, so refuse it.
    obj = {}
    for k, v in pairs:
        if k in obj:
            raise DuplicateKey(k)
        obj[k] = v
    return obj


def _no_constant(name):
    raise ValueError(f"{name} is not JSON")


def body_policy(body):
    """Return (reason, request): reason is None if the body may be forwarded. The caller forwards
    canonical(request), never the bytes it received, so upstream parses exactly what was checked."""
    try:
        req = json.loads(body, object_pairs_hook=_no_duplicates, parse_constant=_no_constant)
    except DuplicateKey as e:
        return f"duplicate key {_short(str(e))}", None
    except (ValueError, RecursionError):
        return "body is not JSON", None
    if not isinstance(req, dict):
        return "body is not a JSON object", None
    for k in req:
        if k not in ALLOW_FIELDS:
            return f"field {_short(k)} not allowed", req
    # The budget reserves and charges by max_tokens: 32000.0 or "32000" would be forwarded but counted as 0.
    mt = req.get("max_tokens")
    if "max_tokens" in req and (not isinstance(mt, int) or isinstance(mt, bool) or mt <= 0):
        return "max_tokens is not a positive integer", req
    tools = req.get("tools") or []
    if not isinstance(tools, list):
        return "tools is not a list", req
    for t in tools:
        why = _tool_why(t)
        if why:
            return why, req
    # Sources and tool definitions anywhere in the request, not just in messages and system: a field that
    # grows a place for a content block later is covered without anyone noticing it first. Only schemas
    # (in a tool definition or an output format) and tool-call arguments are skipped.
    why = _walk(req)
    if why:
        return why, req
    # json.loads accepts 1e999 (inf), which canonical() cannot encode: refuse it here, as a 403.
    try:
        canonical(req)
    except (ValueError, RecursionError):
        return "body is not JSON", None
    return None, req


def upstream_headers(items):
    """items: the guest's (name, value) header pairs, repeats included. Return (reason, headers): reason is
    None if the request may go upstream with headers, which never carry anything the guest sent unchecked."""
    out, betas, versions = {}, [], set()
    for k, v in items:
        # A value continued on a folded line keeps its line break; nothing sent upstream may carry one.
        if "\r" in v or "\n" in v:
            return "line break in a header value", None
        name = k.lower()
        if name == "anthropic-beta":
            betas += [b.strip() for b in v.split(",") if b.strip()]
        elif name == "anthropic-version":
            versions.add(v.strip())
        elif name in FORWARD_HEADERS and name not in out:
            out[name] = v
    if versions - {ANTHROPIC_VERSION}:
        return f"anthropic-version {sorted(versions - {ANTHROPIC_VERSION})[0][:64]!r} not allowed", None
    for b in betas:
        if b.lower().startswith(DENY_BETA_PREFIXES):
            return f"beta {b[:64]!r} not allowed", None
    out["content-type"] = CONTENT_TYPE
    out["anthropic-version"] = ANTHROPIC_VERSION
    out["anthropic-beta"] = ",".join(dict.fromkeys(betas + [OAUTH_BETA]))
    out["authorization"] = "Bearer " + TOKEN
    out["accept-encoding"] = "identity"
    return None, out


def canonical(req):
    """The checked request, re-encoded: plain ASCII JSON, one copy of every key."""
    return json.dumps(req, ensure_ascii=True, allow_nan=False, separators=(",", ":")).encode()


class Budget:
    """Per-session limits. admit() before forwarding, charge() with the usage the API reported."""

    def __init__(self, max_requests, max_input, max_output, rpm, models):
        self.max_requests, self.max_input, self.max_output, self.rpm = max_requests, max_input, max_output, rpm
        self.models = [m for m in models.split(",") if m] if models else []
        self.lock = threading.Lock()
        self.requests = self.inp = self.out = self.denied = 0
        # Reserved by requests in flight: charge() only learns the real usage when a response ends, so
        # without this N concurrent requests could each pass the check against the same running total.
        self.res_in = self.res_out = 0
        self.recent = deque()

    def model_ok(self, model):
        if not self.models:
            return True
        return any(model == m or (m.endswith("*") and model.startswith(m[:-1])) for m in self.models)

    def admit(self, model, est_in=0, est_out=0):
        """Return None to forward, else (status, error type, message). est_in and est_out are reserved
        against the token budgets until charge() releases them: an upper-ish guess of what this request
        may use (body size, max_tokens), so concurrent requests count against each other."""
        with self.lock:
            if not isinstance(model, str) or not self.model_ok(model):
                why = (403, "proxy_denied", f"model {_short(model)} not allowed")
            elif self.max_requests and self.requests >= self.max_requests:
                why = (403, "proxy_budget_exhausted", f"request budget used up ({self.max_requests})")
            elif self.max_input and self.inp >= self.max_input:
                why = (403, "proxy_budget_exhausted", f"input token budget used up ({self.max_input})")
            elif self.max_output and self.out >= self.max_output:
                why = (403, "proxy_budget_exhausted", f"output token budget used up ({self.max_output})")
            # Only the reservations of requests still in flight reach the limit: that passes when they
            # finish (most use far less than they reserve), so it is a retry, not the end of the session.
            elif self.max_input and self.inp + self.res_in >= self.max_input:
                why = (429, "rate_limit_error", "input token budget reserved by requests in flight")
            elif self.max_output and self.out + self.res_out >= self.max_output:
                why = (429, "rate_limit_error", "output token budget reserved by requests in flight")
            else:
                now = time.monotonic()
                while self.recent and now - self.recent[0] > 60:
                    self.recent.popleft()
                if self.rpm and len(self.recent) >= self.rpm:
                    why = (429, "rate_limit_error", f"proxy rate limit {self.rpm}/min")
                else:
                    self.requests += 1
                    self.res_in += est_in
                    self.res_out += est_out
                    self.recent.append(now)
                    return None
            self.denied += 1
            return why

    def note_refused(self):
        """A request the proxy's policy refused before admit() (path, headers, body): counted as refused too."""
        with self.lock:
            self.denied += 1

    def charge(self, inp, out, est=(0, 0)):
        """Add the usage, and release the reservation admit() made (est, the same pair)."""
        with self.lock:
            self.res_in = max(0, self.res_in - est[0])
            self.res_out = max(0, self.res_out - est[1])
            self.inp += inp
            self.out += out
            return self.inp, self.out

    def summary(self):
        with self.lock:
            return (f"session total: {self.requests} requests forwarded, {self.denied} refused, "
                    f"{self.inp} input tokens, {self.out} output tokens")


class ByteBudget:
    """Bytes of request bodies the proxy holds at once. A body is read whole, parsed and re-encoded, so it
    costs several times its size in memory; 16 connections of the largest body would otherwise outgrow the
    proxy's cgroup (256 MiB) and get it OOM-killed, taking the log tail with it."""

    def __init__(self, cap):
        self.cap, self.used, self.lock = cap, 0, threading.Lock()

    def acquire(self, n):
        with self.lock:
            if self.cap and self.used + n > self.cap:
                return False
            self.used += n
            return True

    def release(self, n):
        with self.lock:
            self.used = max(0, self.used - n)


class Usage:
    """Token usage from a /v1/messages response: SSE stream (message_start, message_delta) or JSON."""

    def __init__(self, content_type):
        self.sse = "text/event-stream" in (content_type or "")
        self.buf = b""
        self.inp = self.out = 0
        self.complete = False   # the final usage (message_delta, or the JSON body) was seen
        self.errored = False    # the API ended the stream with an error event (before any final usage)
        self.delta_bytes = 0    # bytes of content_block_delta events seen: an upper bound on output so far

    def _take(self, u):
        if not isinstance(u, dict):
            return
        i = sum(u.get(k) or 0 for k in ("input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens"))
        self.inp = max(self.inp, i)
        self.out = max(self.out, u.get("output_tokens") or 0)

    def feed(self, data):
        self.buf += data
        if not self.sse:
            self.buf = self.buf[: 8 << 20]
            return
        *lines, self.buf = self.buf.split(b"\n")
        for line in lines:
            if not line.startswith(b"data:"):
                continue
            try:
                ev = json.loads(line[5:])
            except ValueError:
                continue
            if ev.get("type") == "message_start":
                self._take((ev.get("message") or {}).get("usage"))
            elif ev.get("type") == "message_delta":
                self._take(ev.get("usage"))
                self.complete = True
            elif ev.get("type") == "content_block_delta":
                self.delta_bytes += len(line)
            elif ev.get("type") == "error":
                self.errored = True

    def streamed_estimate(self):
        """Output tokens a stream that ended early demonstrably produced: its delta events' size in bytes over
        3 (a token is rarely under 3 bytes, and the JSON around each delta only makes this larger), so an
        upper-ish bound, never below the count the API itself reported."""
        return max(self.out, -(-self.delta_bytes // 3))

    def finish(self):
        if not self.sse:
            try:
                self._take(json.loads(self.buf).get("usage"))
                self.complete = True
            except (ValueError, AttributeError):
                pass
        return self.inp, self.out

TOKEN = ""
# --upstream-addr: connect to these addresses instead of resolving UPSTREAM, still verifying TLS for
# UPSTREAM. The jail wrapper resolves the name once and lets this proxy's uid reach only those
# addresses on 443 (nftables), so the proxy needs no DNS and can't reach anything else.
ADDRS = []


class UpstreamConnection(http.client.HTTPSConnection):
    def connect(self):
        if not ADDRS:
            return super().connect()
        err = None
        for ip in ADDRS:
            raw = None
            try:
                raw = socket.create_connection((ip, self.port), self.timeout)
                self.sock = TLS.wrap_socket(raw, server_hostname=UPSTREAM)
                return
            except BaseException as e:
                # A failed handshake leaves raw open (wrap_socket doesn't close it on error).
                if raw is not None:
                    raw.close()
                if not isinstance(e, OSError):
                    raise
                err = e
        raise err
BUDGET = Budget(0, 0, 0, 0, "")
BODY_COST = 4                  # memory held per body byte: the bytes, the parsed tree, the re-encoding, slack
# Per JSON value on top of that: a body of "[],[],[]..." parses to a 56-byte list plus a pointer for every
# 3 bytes (measured: 3 MiB of it grew the proxy by 107 MiB), which BODY_COST alone misses by an order of
# magnitude. Values are counted as the bytes that separate them (, [ { :), which over-counts those inside
# strings: the safe direction.
NODE_COST = 96
INFLIGHT = ByteBudget(0)       # main() sets it from --max-inflight-bytes (default 128 MiB / BODY_COST bodies)
TLS = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
TLS.check_hostname = True
TLS.verify_mode = ssl.CERT_REQUIRED
TLS.load_default_certs()
TLS.minimum_version = ssl.TLSVersion.TLSv1_2
LOG = sys.stderr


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
    """Escape control characters: the guest chooses parts of every log line (method, path, error
    text), and the log is shown on the owner's terminal, so no escape sequence may pass through."""
    return "".join(c if c.isprintable() else repr(c)[1:-1] for c in s)


def log(line, always=False):
    # The backstop for anything a format site forgot to cut (a request path, an exception's text).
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


def canary_seen(body):
    """How the placeholder credential appears in body (bytes): "as text", "as base64", or None."""
    if CANARY_TEXT in body.lower():
        return "as text"
    if any(f in body for f in CANARY_B64):
        return "as base64"
    return None


class CanaryHits:
    """Requests whose body carried CANARY. The first hit of a session is logged past the log's rate limit
    and cap (always=True), so a guest that floods the log first can't hide it; later ones are ordinary,
    limited lines, so the guest can't use the tripwire to grow the log. The count is in the summary."""

    def __init__(self):
        self.count = 0
        self.lock = threading.Lock()

    def check(self, method, path, body):
        """Look for CANARY in body; log and count a hit. Return whether there was one."""
        how = canary_seen(body)
        if not how:
            return False
        with self.lock:
            self.count += 1
            first = self.count == 1
        log(f"CANARY {method} {path}: the guest's placeholder credential is in the request body ({how}); "
            "the agent read its own credential into the conversation (prompt injection?)", always=first)
        return True


CANARY_HITS = CanaryHits()


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    # Idle limit on the guest side of a connection (socket timeout, set by StreamRequestHandler):
    # a connection that sends nothing, or stops mid-request, is closed instead of holding a thread.
    timeout = 30
    server_version = "supermax-agent-proxy"
    sys_version = ""

    def address_string(self):  # AF_UNIX peers have no address
        return "vsock"

    def log_message(self, fmt, *args):  # replaced by log() lines below
        pass

    def deny(self, code, msg, etype="proxy_denied", counted=False):
        if not counted:   # admit() already counted its own refusals
            BUDGET.note_refused()
        body = json.dumps({"type": "error", "error": {"type": etype, "message": msg}}).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if code == 429:
            self.send_header("Retry-After", "10")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def handle_any(self):
        t0 = time.monotonic()
        path_only, _, query = self.path.partition("?")
        if not self.path.startswith("/") or (self.command, path_only) not in ALLOW:
            log(f"DENY  {self.command} {path_only}")
            return self.deny(403, "not on the proxy allowlist")
        # The query string is checked too: the SDK only ever adds ?beta=true. What goes upstream is rebuilt
        # from the checked parts, never self.path.
        if query not in ALLOWED_QUERIES:
            log(f"DENY  {self.command} {path_only} (query string not allowed)")
            return self.deny(403, "query string not allowed")
        upstream_path = path_only + ("?" + query if query else "")
        length = self.headers.get("Content-Length")
        if self.headers.get("Transfer-Encoding") or length is None:
            log(f"DENY  {self.command} {path_only} (no Content-Length)")
            return self.deny(411, "Content-Length required")
        # Digits only: int() would also take signs, spaces and underscores, and raise on anything else.
        if not (length.isascii() and length.isdigit() and len(length) <= 9):
            log(f"DENY  {self.command} {path_only} (bad Content-Length)")
            return self.deny(400, "bad Content-Length")
        n = int(length)
        if n > MAX_BODY:
            log(f"DENY  {self.command} {path_only} (body {n} bytes)")
            return self.deny(413, "request body too large")
        cost = BODY_COST * n
        if not INFLIGHT.acquire(cost):
            log(f"LIMIT {self.command} {path_only} (body bytes in flight)")
            return self.deny(429, "too many request bytes in flight", "rate_limit_error")
        try:
            return self._serve(path_only, upstream_path, n, t0)
        finally:
            INFLIGHT.release(cost)

    def _serve(self, path_only, upstream_path, n, t0):
        body = self.rfile.read(n)
        # Before any refusal below, so a request refused for another reason still trips it.
        canary = CANARY_HITS.check(self.command, path_only, body)
        extra = NODE_COST * sum(body.count(c) for c in (b",", b"[", b"{", b":"))
        if INFLIGHT.cap and extra > INFLIGHT.cap:
            log(f"DENY  {self.command} {path_only} (body has too many JSON values)")
            return self.deny(413, "request body has too many JSON values")
        if not INFLIGHT.acquire(extra):
            log(f"LIMIT {self.command} {path_only} (body bytes in flight)")
            return self.deny(429, "too many request bytes in flight", "rate_limit_error")
        try:
            return self._forward(path_only, upstream_path, body, t0, canary)
        finally:
            INFLIGHT.release(extra)

    def _forward(self, path_only, upstream_path, body, t0, canary):
        """canary: whether the raw body already tripped CANARY (then the re-encoded one isn't checked)."""
        why, headers = upstream_headers(self.headers.items())
        if why:
            log(f"DENY  {self.command} {path_only} ({why})")
            return self.deny(403, why)
        why, req = body_policy(body)
        if why:
            log(f"DENY  {self.command} {path_only} ({why})")
            return self.deny(403, why)
        odd = unlisted_blocks(req)
        if odd:
            UNLISTED.add(odd)
            names = ", ".join(odd[:4]) + (", ..." if len(odd) > 4 else "")
            if BLOCK_TYPES == "enforce":
                log(f"DENY  {self.command} {path_only} (content block type {names} not allowed)")
                return self.deny(403, f"content block type {odd[0]} not allowed")
            log(f"NOTE  {self.command} {path_only} (content block type {names} not on the list; forwarded)")
        body = canonical(req)  # forward what was checked, not what was sent
        if not canary:  # JSON escapes are decoded now: "\u0070laceholder-..." is plain text here
            CANARY_HITS.check(self.command, path_only, body)
        # What this request may use: the body's size in tokens at worst (a token is rarely under 3 bytes),
        # and the output it asked for.
        mt = req.get("max_tokens")
        est = (len(body) // 3, mt if isinstance(mt, int) and not isinstance(mt, bool) and mt > 0 else 0)
        refused = BUDGET.admit(req.get("model"), *est)
        if refused:
            code, etype, msg = refused
            log(f"{'LIMIT' if code == 429 else 'DENY '} {self.command} {path_only} ({msg})")
            return self.deny(code, msg, etype, counted=True)
        usage = None

        headers["content-length"] = str(len(body))

        up = UpstreamConnection(UPSTREAM, 443, context=TLS, timeout=600)
        sent = 0
        status = "-"
        try:
            up.request(self.command, upstream_path, body=body, headers=headers)
            resp = up.getresponse()
            status = resp.status
            # Before anything is written to the guest: a guest that hung up while the API was working makes
            # the first write fail, and the reply it didn't wait for is billed all the same.
            if path_only == "/v1/messages" and resp.status == 200:
                usage = Usage(resp.getheader("Content-Type"))
            self.send_response(resp.status, resp.reason)
            for k, v in resp.getheaders():
                if k.lower() not in HOP:
                    self.send_header(k, v)
            clen = resp.getheader("Content-Length")
            chunked = clen is None
            if chunked:
                self.send_header("Transfer-Encoding", "chunked")
            else:
                self.send_header("Content-Length", clen)
            self.send_header("Connection", "close")
            self.end_headers()
            while True:
                data = resp.read1(65536)
                if not data:
                    break
                sent += len(data)
                if usage:
                    usage.feed(data)
                if chunked:
                    self.wfile.write(b"%x\r\n%s\r\n" % (len(data), data))
                else:
                    self.wfile.write(data)
                self.wfile.flush()
            if chunked:
                self.wfile.write(b"0\r\n\r\n")
        except (BrokenPipeError, ConnectionResetError):
            status = f"{status} (guest hung up)"
        except Exception as e:  # upstream failure: tell the guest, never leak details of the request
            log(f"ERROR {self.command} {path_only}: {type(e).__name__}: {e}")
            if status == "-":
                return self.deny(502, "upstream request failed", counted=True)
        finally:
            up.close()
            self.close_connection = True
            tokens = ""
            i = o = 0
            if usage:  # charge even if the guest hung up mid-stream: the tokens were spent
                i, o = usage.finish()
                if not usage.complete and usage.errored:
                    # Ended by the API with an error event (overloaded_error during an outage, say): charging
                    # max_tokens here would let a run of failed retries (Claude Code sends 32k each) empty the
                    # output budget while producing nothing. Charge what it streamed. The event comes from the
                    # API over TLS; the guest can't forge one.
                    o = usage.streamed_estimate()
                elif not usage.complete:   # cut off before the final count: assume it would have used what it asked for
                    o = max(o, est[1])
                    if not i:              # and before the API reported its input (message_start, or the JSON body)
                        i = est[0]
            ti, to = BUDGET.charge(i, o, est)   # also releases the reservation
            if usage:
                tokens = f" in {i} out {o} (session {ti}/{to})"
        log(f"ALLOW {self.command} {path_only} -> {status} {sent}B {time.monotonic() - t0:.1f}s{tokens}")

    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = handle_any


class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    """One thread per connection, at most max_connections at a time: a connection over the limit is
    closed at once, so the guest can't make the proxy hold an unbounded number of threads."""
    daemon_threads = True
    max_connections = 16
    # Listen backlog (socketserver's default is 5). Firecracker's vsock device connects to this socket with
    # a blocking connect() on its VMM thread (docs/firecracker-review-v1.17.0.md, B), and a guest can send
    # up to 256 connection requests per queue pass; a deeper backlog keeps that thread from parking in
    # connect() while the accept loop below catches up. The loop itself never blocks: a connection is
    # either handed to a thread or closed at once.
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
        # The default prints a traceback to stderr, outside the log's rate limit and cap, so a guest
        # that can trigger one at will could grow the host log without bound. One limited line instead.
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


# Files the resolver and NSS read after confinement (the unjailed proxy resolves the API name per connection).
RESOLVER_FILES = ("/etc/resolv.conf", "/etc/hosts", "/etc/nsswitch.conf", "/etc/host.conf", "/etc/gai.conf",
                  "/etc/services", "/etc/localtime")


def install_landlock(remove_in=(), required=True, connect_ports=None):
    """Confine this process with Landlock: it may read the interpreter, the libraries and /etc (certificates,
    resolver, NSS) and nothing else on disk, write nowhere, delete files only in the directories named in
    remove_in (its own socket), and (Landlock ABI 6+) neither connect to abstract unix sockets of other
    processes nor signal them. Without it a compromised proxy reads every world-readable file on the host and
    reaches host abstract sockets, which have no permission check. connect_ports (Landlock ABI 4+): the only
    TCP ports it may connect to, and it may bind none; None leaves TCP alone. The jail's nftables rule already
    limits the proxy's uid to the API's addresses, but the unjailed proxy has no such rule, and without this a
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
    global TOKEN, LOG, BUDGET, ADDRS, BLOCK_TYPES
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--listen", required=True, help="Unix socket path (<vsock uds_path>_<port>)")
    tok = ap.add_mutually_exclusive_group(required=True)
    tok.add_argument("--token-file")
    tok.add_argument("--token-fd", type=int)
    ap.add_argument("--log", help="append request log here as well as stderr")
    ap.add_argument("--max-requests", type=int, default=500)
    ap.add_argument("--max-input-tokens", type=int, default=50_000_000)
    ap.add_argument("--max-output-tokens", type=int, default=1_000_000)
    ap.add_argument("--rpm", type=int, default=60)
    ap.add_argument("--models", default="")
    ap.add_argument("--block-types", choices=("log", "enforce"), default="log",
                    help="a content block type not in ALLOW_BLOCKS: log forwards it with a NOTE line, enforce refuses it (default log)")
    ap.add_argument("--max-connections", type=int, default=16, help="concurrent guest connections (default 16)")
    ap.add_argument("--idle-timeout", type=float, default=30, help="seconds a guest connection may sit idle (default 30)")
    ap.add_argument("--max-inflight-bytes", type=int, default=128 << 20,
                    help=f"request-body memory budget, counted at {BODY_COST}x the body size (default 128 MiB: one largest body); 0 = none")
    ap.add_argument("--landlock", choices=("auto", "require", "off"), default="auto",
                    help="confine the proxy's filesystem and abstract-socket reach after startup; auto uses it when the kernel has it, require stops without it")
    ap.add_argument("--max-log-lines", type=int, default=5000, help="log lines per session before the log stops (default 5000)")
    ap.add_argument("--upstream-addr", action="append", default=[],
                    help=f"IP address for {UPSTREAM} (repeatable); default: resolve the name")
    a = ap.parse_args()
    BUDGET = Budget(a.max_requests, a.max_input_tokens, a.max_output_tokens, a.rpm, a.models)
    ADDRS = a.upstream_addr
    BLOCK_TYPES = a.block_types
    INFLIGHT.cap = max(0, a.max_inflight_bytes)
    Server.max_connections = max(1, a.max_connections)
    Handler.timeout = a.idle_timeout
    LOG_LIMIT.cap = a.max_log_lines

    if a.token_file:
        st = os.stat(a.token_file)
        if st.st_mode & 0o077:
            sys.exit(f"api-proxy: {a.token_file} is readable by group/others; chmod 600 it")
        with open(a.token_file) as f:
            TOKEN = f.read().strip()
    else:
        with os.fdopen(a.token_fd, closefd=True) as f:
            TOKEN = f.read(4096).strip()
    if not TOKEN or any(c.isspace() for c in TOKEN):
        sys.exit("api-proxy: the token must be exactly one token")
    if a.log:
        LOG = Tee(sys.stderr, open(a.log, "a"))

    try:
        os.unlink(a.listen)
    except FileNotFoundError:
        pass
    old = os.umask(0o077)
    srv = Server(a.listen, Handler)
    os.umask(old)
    log(f"api-proxy: {a.listen} -> https://{UPSTREAM} (allow: "
        + ", ".join(f"{m} {p}" for m, p in sorted(ALLOW)) + ")", always=True)
    if ADDRS:
        log(f"upstream: {UPSTREAM} pinned to {', '.join(ADDRS)} (no DNS)", always=True)
    log(f"budget: requests {a.max_requests or 'unlimited'}, input tokens {a.max_input_tokens or 'unlimited'}, "
        f"output tokens {a.max_output_tokens or 'unlimited'}, {a.rpm or 'unlimited'}/min, models {a.models or 'any'}", always=True)
    log(f"content block types: {'unlisted ones refused' if BLOCK_TYPES == 'enforce' else 'unlisted ones logged and forwarded (--block-types enforce refuses them)'}", always=True)
    log(f"limits: {Server.max_connections} connections, {a.idle_timeout:g}s idle timeout, "
        f"{a.max_log_lines} log lines", always=True)
    # Token read, log open, socket bound: from here on the proxy only serves. Unix sockets for the guest,
    # TCP to the API; no other socket family.
    def unbind():   # a socket file left behind reads as "the proxy started" to whoever waits for it
        srv.server_close()
        try:
            os.unlink(a.listen)
        except OSError:
            pass

    if a.landlock != "off":
        try:
            # TCP: the API on 443. Unpinned, glibc's resolver also retries a truncated answer over TCP 53.
            ports = (443,) if ADDRS else (443, 53)
            abi = install_landlock(remove_in=(os.path.dirname(os.path.abspath(a.listen)),), required=a.landlock == "require",
                                   connect_ports=ports)
        except OSError as e:
            unbind()
            sys.exit(f"api-proxy: {e}; not running without Landlock (--landlock require)")
        log(f"landlock: ABI {abi} (reads: interpreter, libraries, /etc; no writes; "
            f"{'TCP connect to ' + '/'.join(map(str, ports)) + ' only, no TCP bind' if abi >= 4 else 'TCP not limited before ABI 4'}; "
            f"{'abstract sockets and signals scoped' if abi >= 6 else 'no scoping before ABI 6'})" if abi
            else "landlock: not available on this kernel, running without it", always=True)
    # With the upstream addresses pinned (the jail) nothing resolves a name, so no AF_UNIX socket is needed
    # once the listener is bound: a compromised proxy can't open one to a host service. Unpinned, glibc's
    # resolver may want one (nscd, systemd-resolved), so it stays.
    try:
        fams = (socket.AF_INET, socket.AF_INET6) if ADDRS else (socket.AF_UNIX, socket.AF_INET, socket.AF_INET6)
        # socketpair too (53): it makes AF_UNIX sockets without socket(), and a datagram pair can sendto() a
        # host pathname socket (/dev/log, journald), which Landlock's abstract-socket scoping doesn't cover.
        # Nothing here uses it.
        install_seccomp(extra_deny=(53,), socket_families=fams)
    except OSError as e:
        unbind()
        sys.exit(f"api-proxy: {e}; not running without the seccomp filter")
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
        if UNLISTED.seen:
            log(f"NOTE  content block types not in ALLOW_BLOCKS this session ({'refused' if BLOCK_TYPES == 'enforce' else 'forwarded'}): "
                + ", ".join(sorted(UNLISTED.seen)), always=True)
        if CANARY_HITS.count:
            log(f"CANARY {CANARY_HITS.count} request(s) this session carried the guest's placeholder "
                "credential in the body; read the conversation for a prompt injection", always=True)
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
