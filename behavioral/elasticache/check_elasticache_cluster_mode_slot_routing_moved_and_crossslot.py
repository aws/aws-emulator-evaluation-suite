"""elasticache-cluster-mode-slot-routing-moved-and-crossslot."""
from __future__ import annotations

import base64
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "elasticache-cluster-mode-slot-routing-moved-and-crossslot"
GROUP = 'replication-group'
SERVICES = ['elasticache']


_MANAGED_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
]

# Tags for the billable resource, so a leftover can be found and attributed to this check.
_RESOURCE_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
    {"Key": "sim2real", "Value": CHECK},
]


# Marks a data-plane FAIL, so a failure message quoting `Connection refused` or `Read timed out`
# is graded as a fidelity failure rather than an environment error.
DATAPLANE_MARKER = "DATAPLANE_UNIMPLEMENTED"

_REDIS_PORT = 6379
_NODE_TYPE = "cache.t3.micro"

_HANDLER_SRC = r'''"""The RESP ops, run in this process on the in-VPC runner.

They open sockets, return the raw reply bytes and make no assertions: every assertion is in the
check, and the raw bytes (`$-1` vs `$0\\r\\n\\r\\n`) are the evidence.
"""

from __future__ import annotations

import base64
import socket
import ssl
import threading
import time

_CONNECT_TIMEOUT_S = 10
_IO_TIMEOUT_S = 15
_SESSION_SYNC_TIMEOUT_S = 60


# ---------------------------------------------------------------- network vantage point


def _route_source_ip(host: str, port: int) -> str:
    """The source address the kernel WOULD use to reach ``host:port``.

    `connect()` on a UDP socket sends no packets -- it only performs a route lookup and binds the
    local end -- so this is free and cannot be satisfied by anything listening at the far end.
    **Pass an IP literal**: on a hostname the call blocks in `getaddrinfo` instead, which
    `settimeout` does not bound because no socket I/O is involved.
    """
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((host, int(port)))
        return s.getsockname()[0]
    finally:
        s.close()


# ---------------------------------------------------------------- RESP2 + RESP3, framed by hand

# The type bytes, grouped by how the frame is DELIMITED rather than by what the value means -- the
# only thing a framer needs to know.
#
#   _SIMPLE     one CRLF-terminated line and nothing else.
#               + simple string   - error         : integer
#               , double          # boolean       ( big number        (RESP3)
#   _BULKISH    `<t><n>\r\n` then exactly n bytes then CRLF; n<0 is the null form.
#               $ bulk string     = verbatim string   ! blob error     (RESP3)
#   _AGGREGATE  `<t><n>\r\n` then n (or 2n) COMPLETE nested replies.
#               * array   ~ set   > push          (1 element per count)
#               % map     | attribute             (2 elements per count: key then value)
#   b"_"        the RESP3 null, `_\r\n`, which has no length field at all.
#
# The shipped codec this replaces framed `+-:$` only and returned `framing_understood=False` for
# EVERYTHING else, including every `*` array -- which desynchronises the stream, so no check could
# issue a second command after any array reply. That is why nothing in the corpus has ever asserted
# on XRANGE, CLUSTER SLOTS, EXEC, SCAN or a RESP3 aggregate.
_SIMPLE = b"+-:,#("
_BULKISH = b"$=!"
_AGGREGATE = {b"*": 1, b"~": 1, b">": 1, b"%": 2, b"|": 2}

# Bounds the recursion so a hostile or broken `*`-storm cannot exhaust the stack and turn a fidelity
# finding into a crash.
_MAX_DEPTH = 32


class _Desync(Exception):
    """The stream carried something this framer cannot delimit, so the connection is unusable.

    Carries every byte read for the reply so far: those bytes ARE the finding, and the check prints
    them. Never a crash and never discarded.
    """

    def __init__(self, raw: bytes, why: str):
        super().__init__(why)
        self.raw = raw
        self.why = why


def _resp_encode(*args) -> bytes:
    """Encode one command as a RESP2 array of bulk strings.

    Correct for every command including `HELLO 3` and `EVAL <body> <n> <keys...>`: RESP2's
    length-prefixed inline command form is what a RESP3 server also accepts for requests, so the
    encoder needs no version switch. A Lua script body containing CRLF is carried intact because
    the length prefix, not a delimiter scan, decides where the argument ends.
    """
    out = [b"*%d\r\n" % len(args)]
    for a in args:
        raw = a if isinstance(a, bytes) else str(a).encode()
        out.append(b"$%d\r\n" % len(raw))
        out.append(raw)
        out.append(b"\r\n")
    return b"".join(out)


def _open(host: str, port: int, tls: bool):
    """``(sock, tls_mode, tls_error)``. ``tls_mode`` is None when ``tls`` is False.

    On a TLS endpoint the handshake encrypts without verifying the server's identity (SimParity
    CONTRACT.md, Artifact TLS), so ``tls_mode`` is "unverified" and ``tls_error`` is None.
    """
    if not tls:
        s = socket.create_connection((host, int(port)), timeout=_CONNECT_TIMEOUT_S)
        s.settimeout(_IO_TIMEOUT_S)
        return s, None, None
    raw = socket.create_connection((host, int(port)), timeout=_CONNECT_TIMEOUT_S)
    raw.settimeout(_IO_TIMEOUT_S)
    sslctx = ssl.create_default_context()
    sslctx.check_hostname = False
    sslctx.verify_mode = ssl.CERT_NONE
    try:
        wrapped = sslctx.wrap_socket(raw, server_hostname=host)
    except (ssl.SSLError, OSError):
        raw.close()
        raise
    wrapped.settimeout(_IO_TIMEOUT_S)
    return wrapped, "unverified", None


class _Resp:
    """A RESP2/RESP3 connection: send one command, return the COMPLETE RAW reply bytes.

    Raw bytes on purpose -- the semantics live in the framing (`+OK\\r\\n` vs `$-1\\r\\n` vs
    `$0\\r\\n\\r\\n` vs `:-2\\r\\n` vs `*-1\\r\\n` vs `*0\\r\\n`), and any client library normalises
    all of those into `None` / `''` / `-2` / `[]` and hides both the single most consequential Redis
    emulation bug (conflating "key absent" with "key present and empty") and its consumer-group
    equivalent (conflating "no entries pending" with "the group does not exist").

    Aggregates are framed RECURSIVELY and still returned as one flat byte span, so the caller keeps
    byte-level evidence and gets structure only when it asks for it (`_agg`, check-side).
    """

    def __init__(self, sock):
        self.sock = sock
        self.buf = b""

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass

    def _fill(self):
        chunk = self.sock.recv(65536)
        if not chunk:
            raise ConnectionError("endpoint closed the connection mid-reply")
        self.buf += chunk

    def _line(self):
        """One CRLF-terminated line, INCLUDING the trailing CRLF."""
        while b"\r\n" not in self.buf:
            self._fill()
        idx = self.buf.index(b"\r\n") + 2
        line, self.buf = self.buf[:idx], self.buf[idx:]
        return line

    def _exact(self, n):
        while len(self.buf) < n:
            self._fill()
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def _count(self, first: bytes, seen: bytes) -> int:
        try:
            return int(first[1:-2])
        except ValueError:
            raise _Desync(seen, f"the length/count field of {first!r} is not an integer") from None

    def _read_reply(self, depth: int, prefix: bytes = b"") -> bytes:
        """One complete reply, as RAW BYTES, aggregates included.

        ``prefix`` is everything already read for the reply this one is nested inside, so a
        `_Desync` raised at depth 5 still reports the whole partial frame rather than one line of it.
        """
        first = self._line()
        seen = prefix + first
        kind = first[:1]
        if kind == b"_":                       # RESP3 null: `_\r\n`, no length field
            return first
        if kind in _SIMPLE:
            return first
        if kind in _BULKISH:
            n = self._count(first, seen)
            return first if n < 0 else first + self._exact(n + 2)
        mult = _AGGREGATE.get(kind)
        if mult is None:
            raise _Desync(seen, f"{kind!r} is not a RESP type byte at all")
        n = self._count(first, seen)
        if n < 0:                              # RESP2 null array `*-1\r\n`
            return first
        if depth >= _MAX_DEPTH:
            raise _Desync(seen, f"aggregate nesting exceeded {_MAX_DEPTH} levels")
        out = [first]
        for _ in range(n * mult):
            out.append(self._read_reply(depth + 1, b"".join(out)))
        return b"".join(out)

    def call(self, *args) -> tuple[bytes, bool]:
        """Send one command; return ``(raw_reply_bytes, framing_understood)``.

        ``framing_understood`` is False only when the stream carried something no RESP version
        defines. The bytes read so far are still returned -- never discarded and never raised --
        because those bytes ARE the finding, and the check's assertion prints them. The caller must
        stop issuing commands after a False, since the stream is now desynchronised.
        """
        self.sock.sendall(_resp_encode(*args))
        try:
            return self._read_reply(0), True
        except _Desync as exc:
            return exc.raw, False

    def read_push(self, timeout_s: float) -> bytes | None:
        """One SERVER-INITIATED frame, or None if none arrived within ``timeout_s``.

        Separate from `call` because there is no request to pair it with, which is exactly what
        makes a push frame unfakeable by request/response replay.
        """
        old = self.sock.gettimeout()
        self.sock.settimeout(timeout_s)
        try:
            return self._read_reply(0)
        except (socket.timeout, TimeoutError, OSError, _Desync):
            return None
        finally:
            try:
                self.sock.settimeout(old)
            except OSError:
                pass


def _resolve(host):
    """``(ip, error_dict_or_None)``. Resolved ONCE so `_route_source_ip` gets a literal (on a name
    UDP `connect()` blocks in `getaddrinfo`, which `settimeout` does not bound) and so the name
    cannot be looked up a second time and reach a different address than the one we measured."""
    try:
        return socket.gethostbyname(host), None
    except OSError as exc:
        return None, {
            "ok": False,
            "stage": "resolve",
            "errno": getattr(exc, "errno", None),
            "error": f"{type(exc).__name__}: {exc}",
            "host": host,
            "src_ip": None,
            "src_ip_error": None,
            "replies": [],
        }


def _vantage(ip, port):
    """``(src_ip, src_ip_error)`` -- free route lookup, no packets, purely for evidence."""
    try:
        return _route_source_ip(ip, port), None
    except OSError as exc:
        return None, f"{type(exc).__name__}: errno={exc.errno} {exc}"


def _resp_batch(host, port, commands, tls=False) -> dict:
    """Run ``commands`` in order against ``host:port``; return raw replies, base64'd.

    Every command ARGUMENT arrives base64-encoded and every reply leaves base64-encoded, in both
    directions, because the event travels as JSON and a Redis value is arbitrary BYTES. A value
    holding a CRLF -- the sequence RESP uses as its own frame delimiter, and therefore the sharpest
    available test of length-prefixed framing -- cannot be carried by a JSON string without the
    encoder deciding what its bytes mean.

    Serial, never pipelined: each reply is read to completion before the next command is sent, so a
    reply can never be attributed to the wrong command.
    """
    ip, err = _resolve(host)
    if err is not None:
        return err
    src_ip, src_err = _vantage(ip, port)

    try:
        sock, tls_mode, tls_err = _open(ip if not tls else host, port, tls)
        conn = _Resp(sock)
    except (OSError, socket.timeout) as exc:
        return {
            "ok": False,
            "stage": "connect",
            "errno": getattr(exc, "errno", None),
            "error": f"{type(exc).__name__}: {exc}",
            "src_ip": src_ip,
            "src_ip_error": src_err,
            "replies": [],
        }

    replies, stopped_at, framing_ok = [], None, True
    try:
        for i, cmd in enumerate(commands):
            raw, understood = conn.call(*[base64.b64decode(a) for a in cmd])
            replies.append(base64.b64encode(raw).decode())
            if not understood:
                framing_ok, stopped_at = False, i
                break
    except (OSError, socket.timeout, ConnectionError) as exc:
        return {
            "ok": False,
            "stage": "io",
            "errno": getattr(exc, "errno", None),
            "error": f"{type(exc).__name__}: {exc}",
            "src_ip": src_ip,
            "src_ip_error": src_err,
            "tls_mode": tls_mode,
            "tls_error": tls_err,
            "replies": replies,
            "stopped_at": len(replies),
        }
    finally:
        conn.close()

    return {
        "ok": True,
        "stage": "framing" if not framing_ok else "complete",
        "framing_understood": framing_ok,
        "stopped_at": stopped_at,
        # The address the NAME the control plane advertised actually resolved to, from inside the
        # VPC. Reported because `CLUSTER SLOTS` answers in raw IPs while DescribeCacheClusters
        # answers in DNS names, and the only way to assert the two planes agree is to resolve the
        # name at the vantage point that can see it.
        "target_ip": ip,
        "src_ip": src_ip,
        "src_ip_error": src_err,
        "tls_mode": tls_mode,
        "tls_error": tls_err,
        "replies": replies,
    }


def _sessions(host, port, sessions, tls=False) -> dict:
    """N CONCURRENT connections in one op, rendezvoused on a barrier.

    Each session is a list of either a command (a list of base64 args) or a pseudo-command:

        {"sync": 1}      wait until EVERY session reaches its next sync point
        {"sleep_ms": N}  sleep, without sending anything

    Both pseudo-commands append `null` to that session's reply list, so reply indices line up with
    the script the check wrote and no off-by-one can silently shift an assertion onto the wrong
    reply.

    A session that dies ABORTS the barrier rather than leaving its siblings blocked until the op's
    timeout, so one connection's failure is reported as that. Every failure is a return value.
    """
    ip, err = _resolve(host)
    if err is not None:
        return err
    n = len(sessions)
    barrier = threading.Barrier(n)
    results: list = [None] * n
    monotonic0 = time.monotonic()

    def worker(idx: int, script: list) -> None:
        rec: dict = {"ok": False, "stage": None, "error": None, "replies": [], "t": []}
        results[idx] = rec
        try:
            sock, tls_mode, tls_err = _open(ip if not tls else host, port, tls)
        except (OSError, socket.timeout, ssl.SSLError) as exc:
            rec["stage"] = "connect"
            rec["error"] = f"{type(exc).__name__}: {exc}"
            barrier.abort()
            return
        rec["tls_mode"], rec["tls_error"] = tls_mode, tls_err
        conn = _Resp(sock)
        try:
            for step in script:
                if isinstance(step, dict):
                    if "sync" in step:
                        barrier.wait(timeout=_SESSION_SYNC_TIMEOUT_S)
                    else:
                        time.sleep(float(step["sleep_ms"]) / 1000.0)
                    rec["replies"].append(None)
                    rec["t"].append(round(time.monotonic() - monotonic0, 4))
                    continue
                raw, understood = conn.call(*[base64.b64decode(a) for a in step])
                rec["replies"].append(base64.b64encode(raw).decode())
                rec["t"].append(round(time.monotonic() - monotonic0, 4))
                if not understood:
                    rec["stage"] = "framing"
                    return
            rec["ok"] = True
            rec["stage"] = "complete"
        except threading.BrokenBarrierError as exc:
            rec["stage"] = "sync"
            rec["error"] = f"{type(exc).__name__}: a sibling session failed or timed out: {exc}"
        except Exception as exc:  # noqa: BLE001 -- every failure is a return value
            rec["stage"] = rec["stage"] or "io"
            rec["error"] = f"{type(exc).__name__}: {exc}"
            barrier.abort()
        finally:
            conn.close()

    threads = [threading.Thread(target=worker, args=(i, s), daemon=True)
               for i, s in enumerate(sessions)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=_SESSION_SYNC_TIMEOUT_S * 2)
    alive = [i for i, t in enumerate(threads) if t.is_alive()]
    return {
        "ok": all((r or {}).get("ok") for r in results) and not alive,
        "stage": "complete" if not alive else "hung",
        "hung_sessions": alive,
        "sessions": results,
    }


'''

_LOCAL_NS: dict = {}


def _local_client() -> dict:
    """Compile _HANDLER_SRC in this process, on the in-VPC runner, and return its namespace."""
    if not _LOCAL_NS:
        exec(compile(_HANDLER_SRC, "<resp-ops>", "exec"), _LOCAL_NS)  # noqa: S102
    return _LOCAL_NS


def _dp_fail(msg: str) -> AssertionError:
    """The data-plane FAIL, returned rather than raised so a call site keeps `from exc` chaining."""
    return AssertionError(f"{DATAPLANE_MARKER}: {msg}")


def _never_ready(msg: str):
    """A resource the target accepted and never brought to its ready state within the budget."""
    return AssertionError(msg)


def _no_capacity(msg: str):
    """InsufficientCacheClusterCapacity: the account ran out of the node type; the endpoint was never
    advertised, so this is not a data-plane failure."""
    return AssertionError(msg)


def _fault_base(code: str) -> str:
    """Strip the modeled Fault/Exception suffix so error codes compare on their base."""
    for suffix in ("Exception", "Fault"):
        if code and code.endswith(suffix) and len(code) > len(suffix):
            return code[: -len(suffix)]
    return code


def _code_of(exc: ClientError) -> str:
    return _fault_base(exc.response.get("Error", {}).get("Code") or "")


def _msg_of(exc: ClientError) -> str:
    return exc.response.get("Error", {}).get("Message") or str(exc)


def _error_code(fn) -> str:
    """The exact error code ``fn()`` raised; raises AssertionError when it succeeds."""
    try:
        out = fn()
    except ClientError as exc:
        return _code_of(exc)
    raise AssertionError(
        f"the call was expected to be rejected but SUCCEEDED, returning {out!r}. That is the "
        f"over-permissiveness this check exists to catch, not a code mismatch"
    )


def _error_code_and_message(fn) -> tuple:
    """The exact ``(code, message)`` ``fn()`` raised; raises AssertionError when it succeeds."""
    try:
        out = fn()
    except ClientError as exc:
        return _code_of(exc), _msg_of(exc)
    raise AssertionError(
        f"the call was expected to be rejected but SUCCEEDED, returning {out!r}. That is the "
        f"over-permissiveness this check exists to catch, not a code mismatch"
    )


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s so the poll fails
    with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


def _poll(probe, predicate, *, timeout_s: float, interval_s: float):
    """Poll `probe` until `predicate`; return the last observation, or None on timeout."""
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            return None
        time.sleep(interval_s)


def _paginate(client, op: str, key: str, **kwargs):
    """Every page of `op`, flattened on `key`."""
    try:
        pager = client.get_paginator(op)
    except Exception:  # noqa: BLE001 -- no paginator modeled; fall back to one call
        return getattr(client, op)(**kwargs).get(key, [])
    out = []
    for page in pager.paginate(**kwargs):
        out.extend(page.get(key, []))
    return out


def _private_network(ctx, port: int = _REDIS_PORT) -> dict:
    """The run network's private subnets in two zones and a security group of this run's own
    admitting only the in-VPC runner on ``port``; two zones let ElastiCache place the node where
    capacity exists."""
    ec2 = ctx.client("ec2")
    shared = ctx.network()
    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-cache-sg-"),
        Description="sim2real elasticache data plane, in-VPC runner only",
        VpcId=shared.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _MANAGED_TAGS}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _delete_net(ec2, "delete_security_group", GroupId=sg_id))
    ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=[ctx.private_ingress(port)])
    return {"vpc_id": shared.vpc_id, "subnet_ids": shared.private_subnet_ids[:2], "sg_id": sg_id}


# EC2 network teardown waits for AWS-managed ENIs to leave before it deletes. A load balancer,
# directory, endpoint, cluster, function or instance in this VPC deletes ASYNCHRONOUSLY: its delete
# returns while its ENIs still sit in the subnet / security group, so an immediate DeleteSubnet /
# DeleteSecurityGroup / DeleteVpc fails with DependencyViolation. So wait (bounded) for the
# resource's ENIs to go, retry DependencyViolation inside the same window, and raise a final failure
# naming the ENIs still attached; every other error propagates. The window is shared by all of one
# check's network deletes.
_NET_TEARDOWN_S = 630.0
_NET_ENI_FILTER = {"VpcId": "vpc-id", "SubnetId": "subnet-id", "GroupId": "group-id"}
_NET_DEADLINES: dict = {}


def _delete_net(client, op, **ident):
    import time as _time

    from botocore.exceptions import ClientError as _ClientError

    held = _NET_DEADLINES.get(id(client))
    if held is None or held[0] is not client:
        held = _NET_DEADLINES[id(client)] = (client, _time.monotonic() + _NET_TEARDOWN_S)
    deadline = held[1]
    flt = [{"Name": _NET_ENI_FILTER[k], "Values": [v]} for k, v in ident.items() if k in _NET_ENI_FILTER]
    while _net_enis(client, flt) and _time.monotonic() < deadline:
        _time.sleep(10)
    while True:
        try:
            return getattr(client, op)(**ident)
        except _ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            if code != "DependencyViolation":
                raise
            if _time.monotonic() >= deadline:
                # Same exception type and code, so a caller catching ClientError still collects it.
                raise type(exc)(
                    {**exc.response, "Error": {**exc.response.get("Error", {}), "Message": (
                        f"{op}({ident}): DependencyViolation after {_NET_TEARDOWN_S}s; "
                        f"ENIs still attached: {_net_enis(client, flt)}"
                    )}},
                    exc.operation_name,
                ) from exc
        _time.sleep(10)


def _net_enis(client, flt):
    from botocore.exceptions import ClientError as _ClientError

    if not flt:
        return []
    try:
        enis = client.describe_network_interfaces(Filters=flt)["NetworkInterfaces"]
    except _ClientError:
        return []  # a diagnostic only: the delete itself still reports its own failure
    return [f"{e['NetworkInterfaceId']}:{e.get('InterfaceType') or e.get('Description', '')[:40]}" for e in enis]


#: How long the subnet group's delete waits for a deleted cache to release it.
_CSG_DELETE_S = 1100


def _cache_subnet_group(ctx, ec, net: dict) -> str:
    """A cache subnet group of this run's own over the private subnets; its delete waits while the
    deleting cache still holds it."""
    name = ctx.unique_name("sim2real-behav-cache-sng-")
    ec.create_cache_subnet_group(
        CacheSubnetGroupName=name,
        CacheSubnetGroupDescription="sim2real elasticache check, private subnets",
        SubnetIds=net["subnet_ids"],
        Tags=_MANAGED_TAGS,
    )

    def _delete():
        deadline = time.monotonic() + _CSG_DELETE_S
        while True:
            try:
                ec.delete_cache_subnet_group(CacheSubnetGroupName=name)
                return
            except ClientError as exc:
                if _code_of(exc) == "CacheSubnetGroupNotFound":
                    return
                if _code_of(exc) != "CacheSubnetGroupInUse" or time.monotonic() >= deadline:
                    raise
            time.sleep(2)

    ctx.on_cleanup(_delete)
    return name


def _as_bytes(arg) -> bytes:
    return arg if isinstance(arg, bytes) else str(arg).encode()


def _enc_cmd(cmd) -> list:
    return [base64.b64encode(_as_bytes(a)).decode() for a in cmd]


class _Prober:
    """The handler's ops in this process; arguments travel base64'd, since a Redis value is any bytes."""

    def __init__(self, label, fn):
        self.label = label
        self._fn = fn

    def resp(self, host, port, commands, tls=False) -> dict:
        """Run ``commands`` (lists of ``str``/``bytes`` args) and return the handler's result.

        Arguments are base64'd because the event is JSON and a Redis value is arbitrary bytes."""
        return self._fn({"op": "resp", "host": host, "port": int(port), "tls": bool(tls),
                         "commands": [_enc_cmd(c) for c in commands]})

    def sessions(self, host, port, sessions, tls=False) -> dict:
        """Run N concurrent sessions; a ``dict`` step is a ``sync``/``sleep_ms`` pseudo-command."""
        return self._fn({"op": "sessions", "host": host, "port": int(port), "tls": bool(tls),
                         "sessions": [[s if isinstance(s, dict) else _enc_cmd(s) for s in script]
                                      for script in sessions]})


def _dispatch_local(event: dict) -> dict:
    ns = _local_client()
    if event["op"] == "sessions":
        return ns["_sessions"](event["host"], event["port"], event["sessions"],
                               tls=event.get("tls", False))
    return ns["_resp_batch"](event["host"], event["port"], event["commands"],
                             tls=event.get("tls", False))


def _ready_prober(ctx, host, port, *, tls: bool, subject: str) -> _Prober:
    """The in-VPC runner's prober once ``host:port`` answers a PING, or the data-plane failure that
    it never does; polled, because a cache reports 'available' before its endpoint accepts."""
    prober = _Prober("runner-in-vpc", _dispatch_local)
    left = ctx.time_left()
    budget = 300.0 if left is None else max(1.0, min(300.0, left - 5.0))
    deadline = time.monotonic() + budget
    attempts, last = 0, None
    while True:
        attempts += 1
        last = prober.resp(host, port, [["PING"]], tls=tls)
        if last.get("ok"):
            return prober
        if time.monotonic() >= deadline:
            break
        time.sleep(2)
    left = ctx.time_left()
    if left is not None and left <= 6.0:
        raise TimeoutError(f"a RESP connection to {subject} at {host}:{port}: the run budget ended first; not graded")
    raise _dp_fail(
        f"the ElastiCache control plane provisioned {subject} and advertised {host}:{port} "
        f"(tls={tls}), but nothing there accepted a RESP connection from inside its own VPC in "
        f"{attempts} attempts over {budget:.0f}s. An endpoint that cannot be connected to is not a "
        f"data plane. Last: {last!r}")


def _replies(result: dict, commands, *, source: str) -> list:
    """The raw reply bytes for ``commands``, asserting one reply per command."""
    assert result.get("ok"), (
        f"[{source}] the probe did not complete: {result!r}. Commands sent: "
        f"{[list(c) for c in commands]!r}")
    raws = [base64.b64decode(r) for r in result.get("replies", [])]
    assert len(raws) == len(commands), (
        f"[{source}] the endpoint framed {len(raws)} of {len(commands)} replies. Commands sent: "
        f"{[list(c) for c in commands]!r}. Raw replies received: {raws!r}")
    return raws


def _session_replies(result: dict, scripts, *, source: str) -> list:
    """Per-session raw reply lists, asserting every session completed its whole script.

    A pseudo-command's slot is None, so reply indexes match the script's command indexes.
    """
    assert result.get("ok"), (
        f"[{source}] the concurrent-session probe did not complete: {result!r}. Scripts: "
        f"{scripts!r}")
    out = []
    for i, (rec, script) in enumerate(zip(result.get("sessions") or [], scripts)):
        assert rec and rec.get("ok"), f"[{source}] session {i} did not complete: {rec!r}"
        raws = [None if r is None else base64.b64decode(r) for r in rec.get("replies", [])]
        assert len(raws) == len(script), (
            f"[{source}] session {i} returned {len(raws)} of {len(script)} replies: {raws!r}")
        out.append(raws)
    assert len(out) == len(scripts), (
        f"[{source}] {len(out)} of {len(scripts)} sessions reported at all: {result!r}")
    return out


# The handler's framing groups, as bytes literals for indexing a buffer.
_SIMPLE_B = b"+-:,#("
_BULKISH_B = b"$=!"
_AGG_B = {b"*": 1, b"~": 1, b">": 1, b"%": 2, b"|": 2}


def _frame_end(raw: bytes, i: int, *, depth: int = 0) -> int:
    """The index just past the one complete reply that starts at ``raw[i]``.

    Lets aggregates with server-generated ids be split into element spans and compared per element.
    """
    assert i < len(raw), f"ran off the end of a reply while framing at offset {i}: {raw!r}"
    crlf = raw.find(b"\r\n", i)
    assert crlf >= 0, f"no CRLF after offset {i} in {raw!r}"
    j, kind, head = crlf + 2, raw[i:i + 1], raw[i + 1:crlf]
    if kind == b"_" or kind in _SIMPLE_B:
        return j
    if kind in _BULKISH_B:
        n = int(head)
        return j if n < 0 else j + n + 2
    mult = _AGG_B.get(kind)
    assert mult is not None, (
        f"{kind!r} at offset {i} is not a RESP type byte at all, in reply {raw!r}")
    n = int(head)
    if n < 0:
        return j
    assert depth < 32, f"aggregate nesting exceeded 32 levels in {raw!r}"
    for _ in range(n * mult):
        j = _frame_end(raw, j, depth=depth + 1)
    return j


def _agg(raw: bytes, *, source: str = "", cmd: str = "") -> list:
    """One aggregate reply split into its element spans, each still raw bytes.

    A map (`%`) or attribute (`|`) yields ``2n`` flat spans: key, value, key, value.
    """
    kind = raw[:1]
    mult = _AGG_B.get(kind)
    assert mult is not None, (
        f"[{source}] {cmd} must return a RESP aggregate (*, ~, >, % or |), got {raw!r}")
    crlf = raw.index(b"\r\n")
    n = int(raw[1:crlf])
    assert n >= 0, (
        f"[{source}] {cmd} returned the NULL aggregate {raw!r}; there are no elements to read")
    out, i = [], crlf + 2
    for _ in range(n * mult):
        end = _frame_end(raw, i)
        out.append(raw[i:end])
        i = end
    assert i == len(raw), (
        f"[{source}] {cmd} declared {n} elements but its frame has {len(raw) - i} trailing bytes: "
        f"{raw!r}")
    return out


def _resp_int(raw: bytes, *, source: str, cmd: str) -> int:
    """The integer in a RESP ``:<n>\\r\\n`` reply, asserted numeric rather than crashing."""
    assert raw.startswith(b":") and raw.endswith(b"\r\n"), (
        f"[{source}] {cmd} must return a RESP integer reply (:<n>\\r\\n), got {raw!r}")
    try:
        return int(raw[1:-2])
    except ValueError:
        raise AssertionError(
            f"[{source}] {cmd} framed an integer reply but its payload is not an integer: {raw!r}. "
            f"A client's int conversion would raise on this") from None


def _resp_bulk(raw: bytes, *, source: str, cmd: str) -> bytes:
    """The payload of a RESP bulk-string reply; ``$-1\\r\\n`` (absent) is rejected, not b""."""
    assert raw.startswith(b"$"), (
        f"[{source}] {cmd} must return a RESP bulk string ($<len>\\r\\n<bytes>\\r\\n), got {raw!r}")
    head, _, rest = raw[1:].partition(b"\r\n")
    length = int(head)
    assert length >= 0, (
        f"[{source}] {cmd} returned the NULL bulk string {raw!r}, i.e. the value is ABSENT; there "
        f"is no payload to read")
    assert len(rest) == length + 2, (
        f"[{source}] {cmd} declared a {length}-byte bulk string but framed {len(rest) - 2} bytes: "
        f"{raw!r}")
    return rest[:-2]


def _bulk_expected(value: bytes) -> bytes:
    """The exact RESP bulk-string reply a faithful GET of ``value`` must produce, byte for byte."""
    return b"$%d\r\n%s\r\n" % (len(value), value)


def _resp_error_name(raw: bytes, *, source: str, cmd: str) -> str:
    """The error NAME out of a RESP error frame ``-NAME free text\\r\\n``, compared exactly."""
    assert raw.startswith(b"-") and raw.endswith(b"\r\n"), (
        f"[{source}] {cmd} was expected to be refused with a RESP error frame "
        f"(-NAME message\\r\\n), got {raw!r}")
    return raw[1:-2].split(b" ", 1)[0].decode("ascii", "replace")


def _info_field(raw: bytes, field: str, *, source: str) -> int:
    """One integer field out of an INFO bulk string, parsed per line and asserted present."""
    body = _resp_bulk(raw, source=source, cmd="INFO")
    for line in body.split(b"\r\n"):
        if line.startswith(b"#") or b":" not in line:
            continue
        name, _, val = line.partition(b":")
        if name == field.encode():
            try:
                return int(val)
            except ValueError:
                raise AssertionError(
                    f"[{source}] INFO reported {field}={val!r}, which is not an integer") from None
    raise AssertionError(
        f"[{source}] INFO does not report a {field!r} line at all. A Redis engine that serves INFO "
        f"must publish it. Body was {body[:1500]!r}")


def _info_text(raw: bytes, field: str, *, source: str) -> str:
    """One text field out of an INFO bulk string, parsed like `_info_field`."""
    body = _resp_bulk(raw, source=source, cmd="INFO")
    for line in body.split(b"\r\n"):
        if line.startswith(b"#") or b":" not in line:
            continue
        name, _, val = line.partition(b":")
        if name == field.encode():
            return val.decode("ascii", "replace")
    raise AssertionError(
        f"[{source}] INFO does not report a {field!r} line at all. Body was {body[:1500]!r}")


def _engine_at_least(version_text: str, want: tuple) -> bool:
    """Is the engine's own reported version (`INFO server`) at least ``want``?"""
    parts = []
    for p in str(version_text).split("."):
        digits = "".join(ch for ch in p if ch.isdigit())
        parts.append(int(digits) if digits else 0)
    return tuple(parts + [0, 0, 0])[:len(want)] >= want


def _describe_cluster(ec, cluster_id: str, **extra):
    try:
        resp = ec.describe_cache_clusters(CacheClusterId=cluster_id, **extra)
    except ClientError as exc:
        if "NotFound" in _code_of(exc):
            return None
        raise
    items = resp.get("CacheClusters", [])
    return items[0] if items else None


# Returned by _cluster_endpoint when node info never populated, distinct from (None, None) so a
# wait that ran out is never graded as a data-plane gap.
_NODE_INFO_TIMEOUT = object()


def _cluster_endpoint(ctx, ec, cluster_id: str):
    """``(Address, Port)`` for the single cache node, or ``_NODE_INFO_TIMEOUT``.

    Unpopulated node info is provisioning latency; an available cluster with no endpoint is a gap.
    """
    node = _poll(lambda: _describe_cluster(ec, cluster_id, ShowCacheNodeInfo=True),
                 lambda c: bool((c or {}).get("CacheNodes")),
                 timeout_s=_budget_s(ctx, 300), interval_s=2)
    if node is None:
        if _budget_spent(ctx):
            raise TimeoutError(f"cache cluster {cluster_id} node info: the run budget ended first; not graded")
        return _NODE_INFO_TIMEOUT
    nodes = node["CacheNodes"]
    assert len(nodes) == 1, f"asked for one cache node, DescribeCacheClusters reports {nodes!r}"
    endpoint = nodes[0].get("Endpoint") or {}
    return endpoint.get("Address"), endpoint.get("Port")


def _wait_cluster_available(ctx, ec, cluster_id: str) -> dict:
    got = _poll(lambda: _describe_cluster(ec, cluster_id),
                lambda c: c is not None and c.get("CacheClusterStatus") == "available",
                timeout_s=_budget_s(ctx, 1200),
                interval_s=2)
    if got is None:
        if _budget_spent(ctx):
            raise TimeoutError(f"cache cluster {cluster_id} available: the run budget ended first; not graded")
        raise _never_ready(
            f"cache cluster {cluster_id} did not reach 'available' within the bounded wait")
    return got


def _delete_cluster(ec, cluster_id: str, timeout_s: float = 900):
    """Get the billable node deleting; idempotent, and retried through `creating`, which refuses it.

    A node already `deleting` returns immediately.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        current = _describe_cluster(ec, cluster_id)
        if current is None or current.get("CacheClusterStatus") == "deleting":
            return
        try:
            ec.delete_cache_cluster(CacheClusterId=cluster_id)
            return
        except ClientError as exc:
            code = _code_of(exc)
            if code == "CacheClusterNotFound":
                return
            if code != "InvalidCacheClusterState" or time.monotonic() >= deadline:
                raise
            time.sleep(2)


def _teardown_cluster_now(ec, cluster_id: str) -> str:
    """Delete the node inside the check and return the status the API reported.

    Registered cleanup is bounded and cannot fail the check, so deletion is asserted here instead.
    """
    return (ec.delete_cache_cluster(CacheClusterId=cluster_id)["CacheCluster"]
            ["CacheClusterStatus"])


def _describe_rg(ec, rg_id: str):
    try:
        items = ec.describe_replication_groups(ReplicationGroupId=rg_id).get(
            "ReplicationGroups", [])
    except ClientError as exc:
        if "NotFound" in _code_of(exc):
            return None
        raise
    return items[0] if items else None


def _wait_rg_available(ctx, ec, rg_id: str, timeout_s: float = 1500) -> dict:
    got = _poll(lambda: _describe_rg(ec, rg_id),
                lambda g: g is not None and g.get("Status") == "available",
                timeout_s=_budget_s(ctx, timeout_s),
                interval_s=2)
    if got is None:
        if _budget_spent(ctx):
            raise TimeoutError(f"replication group {rg_id} available: the run budget ended first; not graded")
        raise _never_ready(
            f"replication group {rg_id} did not reach 'available' within the bounded wait")
    return got


def _delete_rg(ec, rg_id: str, timeout_s: float = 900):
    """Like `_delete_cluster`: a group already `deleting` is not retried."""
    deadline = time.monotonic() + timeout_s
    while True:
        current = _describe_rg(ec, rg_id)
        if current is None or current.get("Status") == "deleting":
            return
        try:
            ec.delete_replication_group(ReplicationGroupId=rg_id, RetainPrimaryCluster=False)
            return
        except ClientError as exc:
            code = _code_of(exc)
            if code == "ReplicationGroupNotFound":
                return
            if code != "InvalidReplicationGroupState" or time.monotonic() >= deadline:
                raise
            time.sleep(20)


def _teardown_rg_now(ec, rg_id: str) -> str:
    """Delete the replication group inside the check and return the reported status."""
    return ec.delete_replication_group(
        ReplicationGroupId=rg_id, RetainPrimaryCluster=False)["ReplicationGroup"]["Status"]


def _newest_redis_family(ec):
    """``(engine_version, parameter_group_family)`` for the newest Redis the account can create.

    Derived, because the family must match the engine version and old engines are deprecated.
    """
    versions = _paginate(ec, "describe_cache_engine_versions", "CacheEngineVersions",
                         Engine="redis")
    assert versions, "describe_cache_engine_versions reports no 'redis' engine version at all"

    def key(v):
        parts = []
        for p in str(v.get("EngineVersion", "")).split("."):
            parts.append(int(p) if p.isdigit() else 0)
        return tuple(parts + [0, 0, 0])[:3]

    newest = max(versions, key=key)
    family = newest.get("CacheParameterGroupFamily")
    version = newest.get("EngineVersion")
    assert family and version, (
        f"the newest redis engine version entry is missing EngineVersion or "
        f"CacheParameterGroupFamily: {newest!r}")
    return version, family


# The slot function, computed independently on the check side.

_SLOTS = 16384


def _crc16(data: bytes) -> int:
    """CRC16/XMODEM, the polynomial Redis Cluster uses to map a key to a slot.

    Computed independently so the slot in a `-MOVED` redirect can be checked against the key.
    """
    crc = 0
    for byte in data:
        crc ^= byte << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    return crc


def _slot_of(key: bytes) -> int:
    """The slot ``key`` belongs to, honouring the hash tag.

    If the key contains ``{`` followed by a non-empty run before the next ``}``, ONLY that run is
    hashed -- which is how a client forces two keys to co-locate so a multi-key command is legal.
    """
    start = key.find(b"{")
    if start >= 0:
        end = key.find(b"}", start + 1)
        if end > start + 1:
            key = key[start + 1:end]
    return _crc16(key) % _SLOTS


# Known-answer vectors (canonical Redis Cluster examples plus the hash-tag property), asserted
# before anything is provisioned so the check never measures its own arithmetic bug.
_KNOWN_SLOTS = {b"foo": 12182, b"bar": 5061, b"a{u}1": 11826}


def _parse_slot_ranges(text: str) -> list:
    """``"0-2190,3557-5461"`` -> ``[(0, 2190), (3557, 5461)]``; a shard can own disjoint ranges."""
    out = []
    for part in str(text).split(","):
        part = part.strip()
        if not part:
            continue
        lo, dash, hi = part.partition("-")
        assert dash and lo.isdigit() and hi.isdigit(), (
            f"a shard's Slots entry must be `<lo>-<hi>`, got {part!r} in {text!r}")
        out.append((int(lo), int(hi)))
    assert out, f"a shard reported an unparseable Slots string {text!r}"
    return out


def _slot_set(ranges) -> set:
    out: set = set()
    for lo, hi in ranges:
        out |= set(range(lo, hi + 1))
    return out


def _cluster_slots(raw: bytes, *, source: str) -> list:
    """`CLUSTER SLOTS` -> ``[{start, end, ip, port, node_id}, ...]`` for each range's primary.

    Each range is (start, end, primary, *replicas); each node is (ip, port, id, metadata-map).
    """
    out = []
    for rng in _agg(raw, source=source, cmd="CLUSTER SLOTS"):
        parts = _agg(rng, source=source, cmd="CLUSTER SLOTS range")
        assert len(parts) >= 3, (
            f"[{source}] a CLUSTER SLOTS range must be (start, end, primary, ...), got {parts!r}")
        start = _resp_int(parts[0], source=source, cmd="CLUSTER SLOTS start")
        end = _resp_int(parts[1], source=source, cmd="CLUSTER SLOTS end")
        node = _agg(parts[2], source=source, cmd="CLUSTER SLOTS primary")
        assert len(node) >= 3, (
            f"[{source}] a CLUSTER SLOTS node must be (ip, port, id, ...), got {node!r}")
        out.append({
            "start": start,
            "end": end,
            "ip": _resp_bulk(node[0], source=source, cmd="CLUSTER SLOTS ip").decode(),
            "port": _resp_int(node[1], source=source, cmd="CLUSTER SLOTS port"),
            "node_id": _resp_bulk(node[2], source=source, cmd="CLUSTER SLOTS id").decode(),
        })
    return out


def _moved(raw: bytes, *, source: str, cmd: str):
    """``(slot, ip, port)`` out of a ``-MOVED <slot> <ip>:<port>`` redirect, all fields asserted."""
    name = _resp_error_name(raw, source=source, cmd=cmd)
    assert name == "MOVED", (
        f"[{source}] {cmd} must be redirected with a `-MOVED` error frame, got error name {name!r} "
        f"in {raw!r}")
    body = raw[1:-2].decode("ascii", "replace").split()
    assert len(body) == 3, (
        f"[{source}] a MOVED redirect must be `-MOVED <slot> <ip>:<port>` (three space-separated "
        f"fields), got {raw!r}")
    assert body[1].isdigit(), f"[{source}] the slot field of {raw!r} is not an integer"
    ip, colon, port = body[2].rpartition(":")
    assert colon and port.isdigit() and ip, (
        f"[{source}] the target field of {raw!r} is not `<ip>:<port>`")
    return int(body[1]), ip, int(port)


_N_SHARDS = 3


@tags("axis:rejection", "cap:c2", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "concern:representation", "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """A 3-shard cluster-mode group's CLUSTER SLOTS is a total 0-16383 partition matching the
    control plane; a key sent to a non-owner gets -MOVED with its CRC16 slot and owner; a cross-slot
    MSET is refused -CROSSSLOT with neither key written, while hash-tagged keys succeed."""
    # Verify the slot arithmetic before anything is provisioned.
    for key, want in _KNOWN_SLOTS.items():
        got = _slot_of(key)
        assert got == want, (
            f"this check's own CRC16 slot function maps {key!r} to {got}, not the known-answer "
            f"{want}. Every assertion below compares the engine's routing against this function, so "
            f"a wrong implementation here would measure our bug instead of the engine's")
    assert _slot_of(b"a{u}1") == _slot_of(b"a{u}2") == _slot_of(b"{u}"), (
        "the hash-tag rule is not implemented on this side: `a{u}1`, `a{u}2` and `{u}` must all hash "
        "to the same slot, because only the run between the braces is hashed")

    ec = ctx.client("elasticache")
    net = _private_network(ctx)
    subnet_group = _cache_subnet_group(ctx, ec, net)
    engine_version, family = _newest_redis_family(ec)

    # Cluster mode requires the `.cluster.on` parameter-group family, derived from the engine's.
    cluster_pg = f"default.{family}.cluster.on"

    rg_id = ctx.unique_name("sim2real-behav-eccm-")
    try:
        created = ec.create_replication_group(
            ReplicationGroupId=rg_id,
            ReplicationGroupDescription="sim2real cluster-mode slot routing check",
            Engine="redis",
            EngineVersion=engine_version,
            CacheNodeType=_NODE_TYPE,
            NumNodeGroups=_N_SHARDS,
            ReplicasPerNodeGroup=0,
            CacheParameterGroupName=cluster_pg,
            CacheSubnetGroupName=subnet_group,
            SecurityGroupIds=[net["sg_id"]],
            TransitEncryptionEnabled=False,
            SnapshotRetentionLimit=0,
            Tags=_RESOURCE_TAGS,
        )["ReplicationGroup"]
    except ClientError as exc:
        if _code_of(exc) != "InsufficientCacheClusterCapacity":
            raise
        raise _no_capacity(
            f"no {_NODE_TYPE} capacity for a {_N_SHARDS}-shard group in subnet group "
            f"{subnet_group}: {_msg_of(exc)}") from exc
    ctx.on_cleanup(lambda r=rg_id: _delete_rg(ec, r))
    assert created["Status"] == "creating", (
        f"create_replication_group reported Status={created['Status']!r}, not 'creating'")

    try:
        group = _wait_rg_available(ctx, ec, rg_id, timeout_s=1500)
        assert group.get("ClusterEnabled") is True, (
            f"the group was created with NumNodeGroups={_N_SHARDS} and the {cluster_pg!r} parameter "
            f"family but reports ClusterEnabled={group.get('ClusterEnabled')!r}; without cluster "
            f"mode there is no slot topology at all")
        cfg = group.get("ConfigurationEndpoint") or {}
        assert cfg.get("Address"), (
            f"a cluster-mode-ENABLED group must expose a ConfigurationEndpoint, got {cfg!r}; that "
            f"is the only address a cluster-aware client can bootstrap its slot map from")

        shards = group.get("NodeGroups") or []
        assert len(shards) == _N_SHARDS, (
            f"asked for {_N_SHARDS} shards, DescribeReplicationGroups reports {len(shards)}: "
            f"{[(s.get('NodeGroupId'), s.get('Slots')) for s in shards]!r}")

        # The control plane's own shard bookkeeping must already be a total partition.
        cp_ranges = {}
        for shard in shards:
            sid = shard.get("NodeGroupId")
            assert shard.get("Slots"), (
                f"shard {sid!r} of an available group reports no Slots: {shard!r}")
            cp_ranges[sid] = _parse_slot_ranges(shard["Slots"])
        cp_sets = {sid: _slot_set(r) for sid, r in cp_ranges.items()}
        union = set().union(*cp_sets.values())
        assert union == set(range(_SLOTS)), (
            f"DescribeReplicationGroups' shard Slots cover {len(union)} of the {_SLOTS} slots; the "
            f"partition must be TOTAL. Missing: "
            f"{sorted(set(range(_SLOTS)) - union)[:8]!r}")
        assert sum(len(s) for s in cp_sets.values()) == _SLOTS, (
            f"the shards' Slots sets overlap: they sum to "
            f"{sum(len(s) for s in cp_sets.values())} across {_SLOTS} slots. Two shards claiming one "
            f"slot means writes to it are non-deterministic")

        # Cluster mode reports no ReadEndpoint on NodeGroupMembers, so the address comes from the
        # member cache cluster, resolved at the vantage point because the private name resolves
        # nowhere else and CLUSTER SLOTS answers in raw IPs.
        nodes = {}
        for shard in shards:
            sid = shard["NodeGroupId"]
            members = shard.get("NodeGroupMembers") or []
            assert len(members) == 1, (
                f"shard {sid!r} was created with ReplicasPerNodeGroup=0 and must report exactly one "
                f"member, got {members!r}")
            member_id = members[0]["CacheClusterId"]
            member = _poll(
                lambda m=member_id: _describe_cluster(ec, m, ShowCacheNodeInfo=True),
                lambda c: bool((c or {}).get("CacheNodes")),
                timeout_s=_budget_s(ctx, 300), interval_s=2)
            if member is None:
                if _budget_spent(ctx):
                    raise TimeoutError(f"member cache cluster {member_id} of shard {sid} CacheNodes: the run budget ended first; not graded")
                raise _never_ready(
                    f"member cache cluster {member_id} of shard {sid} never populated CacheNodes")
            endpoint = (member["CacheNodes"][0].get("Endpoint") or {})
            assert endpoint.get("Address") and endpoint.get("Port"), (
                f"shard {sid}'s member {member_id} advertises {endpoint!r}, not an address and a "
                f"port")
            dial_host, dial_port = ctx.endpoint_host(endpoint["Address"], endpoint["Port"])
            nodes[sid] = {"id": member_id, "host": dial_host, "port": dial_port,
                          "wire_port": endpoint["Port"]}

        first_sid = sorted(nodes)[0]
        probe = _ready_prober(ctx, nodes[first_sid]["host"], nodes[first_sid]["port"],
                             tls=False,
                             subject=f"shard {first_sid} of cluster-mode group {rg_id}")
        src = probe.label

        def call(sid, cmds):
            host, port = nodes[sid]["host"], nodes[sid]["port"]
            result = probe.resp(host, port, cmds)
            return _replies(result, cmds, source=src), result

        for sid in sorted(nodes):
            _, res = call(sid, [["PING"]])
            ip = res.get("target_ip")
            assert ip, (
                f"[{src}] the probe did not report the address {nodes[sid]['host']!r} resolved to "
                f"(target_ip={ip!r}); without it the slot map's raw IPs cannot be matched to the "
                f"control plane's DNS names")
            nodes[sid]["ip"] = ip
        by_ip = {n["ip"]: sid for sid, n in nodes.items()}
        resolved = {sid: n["ip"] for sid, n in nodes.items()}
        assert len(by_ip) == _N_SHARDS, (
            f"[{src}] the {_N_SHARDS} shard node names resolved to only {len(by_ip)} distinct "
            f"addresses: {resolved!r}. Distinct shards sharing one address is a single backend "
            f"wearing three names, which is the flat-keyspace failure this check exists to catch")

        # CLUSTER SLOTS is a total, non-overlapping partition.
        raws, _ = call(first_sid, [["CLUSTER", "SLOTS"], ["DBSIZE"]])
        smap = _cluster_slots(raws[0], source=src)
        assert len(smap) == _N_SHARDS, (
            f"[{src}] CLUSTER SLOTS reports {len(smap)} ranges for a {_N_SHARDS}-shard group: "
            f"{smap!r}. A target that answers one `0-16383` range for three shards is telling every "
            f"cluster-aware client to pin all traffic to a single node")
        wire_union: set = set()
        for rng in smap:
            block = set(range(rng["start"], rng["end"] + 1))
            assert not (wire_union & block), (
                f"[{src}] CLUSTER SLOTS ranges OVERLAP: {sorted(wire_union & block)[:8]!r} appears "
                f"in more than one range. {smap!r}")
            wire_union |= block
        assert wire_union == set(range(_SLOTS)), (
            f"[{src}] CLUSTER SLOTS covers {len(wire_union)} of the {_SLOTS} slots. A slot owned by "
            f"nobody is a key that can never be written. Missing: "
            f"{sorted(set(range(_SLOTS)) - wire_union)[:8]!r}")

        # The wire's slot map agrees with the control plane.
        assert {r["ip"] for r in smap} == set(by_ip), (
            f"[{src}] CLUSTER SLOTS names the addresses {sorted({r['ip'] for r in smap})!r} while "
            f"DescribeCacheClusters' member endpoints resolve to {sorted(by_ip)!r}. The engine is "
            f"describing a topology the control plane did not build")
        for rng in smap:
            assert rng["port"] == nodes[by_ip[rng["ip"]]]["wire_port"], (
                f"[{src}] CLUSTER SLOTS advertises port {rng['port']} for range "
                f"{rng['start']}-{rng['end']}, not the port the shard's endpoint advertises "
                f"{nodes[by_ip[rng['ip']]]['wire_port']}")
            sid = by_ip[rng["ip"]]
            block = set(range(rng["start"], rng["end"] + 1))
            assert block <= cp_sets[sid], (
                f"[{src}] the wire says {rng['ip']} (shard {sid}) owns slots "
                f"{rng['start']}-{rng['end']}, but the control plane assigns shard {sid} the ranges "
                f"{cp_ranges[sid]!r}. The two planes disagree about which node holds which slot, so "
                f"one of them is routing clients wrong")

        # A key the contacted node does not own is redirected with -MOVED; each key's owner is known
        # from our own slot arithmetic.
        owner_of = {}
        for key in (b"foo", b"bar", b"baz"):
            slot = _slot_of(key)
            owners = [sid for sid, s in cp_sets.items() if slot in s]
            assert len(owners) == 1, (
                f"our slot {slot} for {key!r} is claimed by {owners!r}, not by exactly one shard")
            owner_of[key] = owners[0]

        redirect_key = next(k for k in owner_of if owner_of[k] != first_sid)
        wrong_node = first_sid
        right_node = owner_of[redirect_key]
        kname = redirect_key.decode()

        moved_raws, _ = call(wrong_node, [["GET", kname], ["SET", kname, "v"]])
        for raw, cmd in zip(moved_raws, (f"GET {kname}", f"SET {kname}")):
            slot, ip, port = _moved(raw, source=src, cmd=cmd)
            assert slot == _slot_of(redirect_key), (
                f"[{src}] the MOVED redirect for {kname!r} names slot {slot}, but CRC16 of that key "
                f"mod {_SLOTS} is {_slot_of(redirect_key)}. The slot in a redirect is a function of "
                f"the key the CLIENT chose -- a target that has not implemented the hash cannot get "
                f"this right, and a recorded response cannot contain it")
            assert ip == nodes[right_node]["ip"] and port == nodes[right_node]["wire_port"], (
                f"[{src}] the MOVED redirect for {kname!r} points at {ip}:{port}, but slot {slot} "
                f"belongs to shard {right_node} at {nodes[right_node]['ip']}:"
                f"{nodes[right_node]['wire_port']}. A redirect to the wrong node sends the client "
                f"into a loop")
            assert ip != nodes[wrong_node]["ip"], (
                f"[{src}] the node at {nodes[wrong_node]['ip']} redirected {kname!r} to ITSELF "
                f"({ip}); a self-redirect is an infinite loop for every cluster client")
            assert ip != cfg.get("Address"), (
                f"[{src}] the MOVED redirect points at the configuration endpoint "
                f"{cfg.get('Address')!r} rather than at the owning node's address; the redirect "
                f"protocol addresses NODES")

        # The correct owner answers instead of redirecting.
        owner_raws, _ = call(right_node, [["GET", kname]])
        assert owner_raws[0] == b"$-1\r\n", (
            f"[{src}] the node that OWNS slot {_slot_of(redirect_key)} answered `GET {kname}` with "
            f"{owner_raws[0]!r}, expected the null bulk string `$-1\\r\\n` for a key never written. "
            f"The owner must answer, not redirect -- and it must not invent a value")

        # A cross-slot multi-key command is refused, atomically.
        x1, x2 = b"sim2real:cross:alpha", b"sim2real:cross:beta"
        s1, s2 = _slot_of(x1), _slot_of(x2)
        assert s1 != s2, (
            f"the two cross-slot probe keys hash to the same slot ({s1}); this arm needs two "
            f"different slots to be meaningful")
        o1 = next(sid for sid, s in cp_sets.items() if s1 in s)
        o2 = next(sid for sid, s in cp_sets.items() if s2 in s)

        cross, _ = call(o1, [["MSET", x1.decode(), "v1", x2.decode(), "v2"]])
        assert _resp_error_name(cross[0], source=src, cmd="MSET across two slots") == "CROSSSLOT", (
            f"[{src}] `MSET` over keys in slots {s1} and {s2} must be refused with `-CROSSSLOT`, got "
            f"{cross[0]!r}. `-CROSSSLOT` being raised is the standard way an application DISCOVERS "
            f"it needs a hash tag; a target that accepts the command lets code ship that real "
            f"ElastiCache rejects at runtime")

        # Each key is read from its own owner, so a MOVED cannot be mistaken for an absence.
        absent1, _ = call(o1, [["GET", x1.decode()]])
        absent2, _ = call(o2, [["GET", x2.decode()]])
        assert absent1[0] == b"$-1\r\n", (
            f"[{src}] the REFUSED cross-slot MSET still wrote {x1!r}: its owner (shard {o1}) "
            f"answered {absent1[0]!r}, expected `$-1\\r\\n`. A rejected multi-key write must be "
            f"atomic in its failure")
        assert absent2[0] == b"$-1\r\n", (
            f"[{src}] the REFUSED cross-slot MSET wrote {x2!r} even though it refused the command: "
            f"its owner (shard {o2}) answered {absent2[0]!r}. The command was refused as a whole, so "
            f"NEITHER key may exist -- a target that applied the half it could reach has no "
            f"multi-key atomicity at all")

        # Hash-tagged keys co-locate and the same command succeeds.
        t1, t2 = b"sim2real:{tagged}:alpha", b"sim2real:{tagged}:beta"
        assert _slot_of(t1) == _slot_of(t2), (
            f"the hash-tagged control keys must co-locate by our own arithmetic, got "
            f"{_slot_of(t1)} and {_slot_of(t2)}")
        tag_owner = next(sid for sid, s in cp_sets.items() if _slot_of(t1) in s)
        tagged, _ = call(tag_owner, [
            ["MSET", t1.decode(), "tv1", t2.decode(), "tv2"],
            ["GET", t1.decode()],
            ["GET", t2.decode()],
        ])
        assert tagged[0] == b"+OK\r\n", (
            f"[{src}] control: `MSET` over two keys sharing the hash tag `{{tagged}}` -- and "
            f"therefore slot {_slot_of(t1)} -- must succeed with `+OK\\r\\n`, got {tagged[0]!r}. If "
            f"this failed too, the earlier `-CROSSSLOT` was not about slots at all and proved "
            f"nothing")
        assert tagged[1] == _bulk_expected(b"tv1") and tagged[2] == _bulk_expected(b"tv2"), (
            f"[{src}] control: the hash-tagged MSET reported +OK but the values do not read back: "
            f"{tagged[1]!r} {tagged[2]!r}")

        # Every shard serves only its own keys; answering another's value means a shared backend.
        per_shard = {}
        for sid in sorted(cp_sets):
            key = next(f"sim2real:probe:{sid}:{i}".encode() for i in range(100_000)
                       if _slot_of(f"sim2real:probe:{sid}:{i}".encode()) in cp_sets[sid])
            per_shard[sid] = key
        for sid, key in per_shard.items():
            value = f"value-of-{sid}".encode()
            reps, _ = call(sid, [["SET", key.decode(), value], ["GET", key.decode()],
                                 ["DBSIZE"]])
            assert reps[0] == b"+OK\r\n", (
                f"[{src}] control: SET of {key!r} on its own owner (shard {sid}) returned "
                f"{reps[0]!r}, not `+OK`")
            assert reps[1] == _bulk_expected(value), (
                f"[{src}] control: shard {sid} returned {reps[1]!r} for its own key {key!r}, not "
                f"{_bulk_expected(value)!r}")
        for sid, key in per_shard.items():
            for other in sorted(per_shard):
                if other == sid:
                    continue
                reps, _ = call(other, [["GET", key.decode()]])
                slot, ip, _port = _moved(reps[0], source=src,
                                         cmd=f"GET {key!r} on the non-owning shard {other}")
                assert ip == nodes[sid]["ip"], (
                    f"[{src}] control: shard {other} answered a request for shard {sid}'s key "
                    f"{key!r} by redirecting to {ip}, not to the owner {nodes[sid]['ip']}")
                assert slot == _slot_of(key), (
                    f"[{src}] control: the redirect for {key!r} names slot {slot}, not "
                    f"{_slot_of(key)}")
    finally:
        # Inline teardown: registered cleanup is bounded at 60s and a 3-shard group takes minutes.
        status = _teardown_rg_now(ec, rg_id)
        assert status == "deleting", (
            f"DeleteReplicationGroup on {rg_id} reported Status={status!r}, not 'deleting'; a group "
            f"that does not enter the deleting state keeps its {_N_SHARDS} nodes billing")
        gone = _poll(lambda: _describe_rg(ec, rg_id), lambda g: g is None,
                     timeout_s=_budget_s(ctx, 1500), interval_s=2)
        assert gone is None, (
            f"replication group {rg_id} still resolves after the delete and a bounded wait: "
            f"{gone!r}. Its {_N_SHARDS} cache nodes are still billing")
        got = _error_code_and_message(lambda: ec.describe_replication_groups(
            ReplicationGroupId=rg_id))
        assert got == ("ReplicationGroupNotFound", f"ReplicationGroup {rg_id} not found."), (
            f"a deleted replication group must be reported as ReplicationGroupNotFound with the "
            f"exact message 'ReplicationGroup {rg_id} not found.', got {got!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
