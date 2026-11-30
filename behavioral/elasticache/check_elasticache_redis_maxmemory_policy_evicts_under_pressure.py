"""elasticache-redis-maxmemory-policy-evicts-under-pressure."""
from __future__ import annotations

import base64
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "elasticache-redis-maxmemory-policy-evicts-under-pressure"
GROUP = 'cache-cluster'
SERVICES = ['elasticache']

# ===== helpers =====

_MANAGED_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
]

# Tags for the billable resource; `sim2real` names the scenario so a leftover can be attributed.
_RESOURCE_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
    {"Key": "sim2real", "Value": CHECK},
]


# Marks a native data-plane failure, so errno text such as `Connection refused` in the message is
# graded as a fidelity failure rather than an environment error.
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

_CONNECT_TIMEOUT_S = 10
_IO_TIMEOUT_S = 15


# ---------------------------------------------------------------- network vantage point


def _route_source_ip(host: str, port: int) -> str:
    """The source address the kernel WOULD use to reach ``host:port``.

    `connect()` on a UDP socket sends no packets — it only performs a route lookup and binds the
    local end — so this is free and cannot be satisfied by anything listening at the far end.
    **Pass an IP literal**: on a hostname the call blocks in `getaddrinfo` instead, which
    `settimeout` does not bound because no socket I/O is involved.
    """
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((host, int(port)))
        return s.getsockname()[0]
    finally:
        s.close()


# ---------------------------------------------------------------- RESP2, framed by hand


def _resp_encode(*args) -> bytes:
    """Encode one command as a RESP2 array of bulk strings."""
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
    """A minimal RESP2 connection: send one command, return the RAW reply bytes.

    Raw bytes on purpose — the semantics live in the framing (`+OK\\r\\n` vs `$-1\\r\\n` vs
    `$0\\r\\n\\r\\n` vs `:-2\\r\\n`), and any client library normalises all of those into
    `None` / `''` / `-2` and hides the single most consequential Redis emulation bug, which is
    conflating "key absent" with "key present and empty".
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

    def call(self, *args) -> tuple[bytes, bool]:
        """Send one command; return ``(raw_reply_bytes, framing_understood)``.

        ``framing_understood`` is False for a reply type this codec does not frame (an array, or a
        byte that is not a RESP type at all). The bytes read so far are still returned — never
        discarded and never raised — because those bytes ARE the finding, and the check's assertion
        prints them. The caller must stop issuing commands after a False, since the stream is now
        desynchronised.
        """
        self.sock.sendall(_resp_encode(*args))
        first = self._line()
        kind = first[:1]
        if kind in (b"+", b"-", b":"):
            return first, True
        if kind == b"$":
            try:
                length = int(first[1:-2])
            except ValueError:
                return first, False
            if length < 0:
                return first, True
            return first + self._exact(length + 2), True
        return first, False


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
    """``(src_ip, src_ip_error)`` — free route lookup, no packets, purely for evidence."""
    try:
        return _route_source_ip(ip, port), None
    except OSError as exc:
        return None, f"{type(exc).__name__}: errno={exc.errno} {exc}"


def _resp_batch(host, port, commands, tls=False) -> dict:
    """Run ``commands`` in order against ``host:port``; return raw replies, base64'd.

    Every command ARGUMENT arrives base64-encoded and every reply leaves base64-encoded, in both
    directions, because the event travels as JSON and a Redis value is arbitrary BYTES. A value
    holding a CRLF — the sequence RESP2 uses as its own frame delimiter, and therefore the sharpest
    available test of length-prefixed framing — cannot be carried by a JSON string without the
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
        "src_ip": src_ip,
        "src_ip_error": src_err,
        "tls_mode": tls_mode,
        "tls_error": tls_err,
        "replies": replies,
    }


def _fill(host, port, key_prefix, start, count, size, tls=False) -> dict:
    """SET ``count`` keys of ``size`` bytes each, tallying DISTINCT raw replies.

    The value is generated here rather than shipped in the event, so a 100 MB write costs a 200-byte
    request. Identical replies are tallied by their RAW BYTES, so an `-OOM` or `-MISCONF` error
    reply is still visible as its own key — the summarisation cannot turn a refusal into
    "written: N".
    """
    ip, err = _resolve(host)
    if err is not None:
        return err
    try:
        sock, tls_mode, tls_err = _open(ip if not tls else host, port, tls)
        conn = _Resp(sock)
    except (OSError, socket.timeout) as exc:
        return {
            "ok": False,
            "stage": "connect",
            "error": f"{type(exc).__name__}: {exc}",
            "written": 0,
            "distinct_replies": {},
        }
    payload = b"v" * int(size)
    tally: dict = {}
    written, io_error = 0, None
    try:
        for i in range(int(start), int(start) + int(count)):
            raw, understood = conn.call(b"SET", f"{key_prefix}{i}".encode(), payload)
            k = base64.b64encode(raw).decode()
            tally[k] = tally.get(k, 0) + 1
            written += 1
            if not understood:
                break
    except (OSError, socket.timeout, ConnectionError) as exc:
        io_error = f"{type(exc).__name__}: {exc}"
    finally:
        conn.close()
    return {
        "ok": io_error is None,
        "stage": "complete" if io_error is None else "io",
        "error": io_error,
        "tls_mode": tls_mode,
        "tls_error": tls_err,
        "first": int(start),
        "written": written,
        "distinct_replies": tally,
    }


'''

_LOCAL_NS: dict = {}


def _local_client() -> dict:
    """Compile _HANDLER_SRC in this process, on the in-VPC runner, and return its namespace."""
    if not _LOCAL_NS:
        exec(compile(_HANDLER_SRC, "<resp-ops>", "exec"), _LOCAL_NS)  # noqa: S102
    return _LOCAL_NS


def _dp_fail(msg: str) -> AssertionError:
    """The native data-plane fidelity failure, returned so a call site keeps `from exc` chaining."""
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


def _poll(probe, predicate, *, timeout_s: float, interval_s: float):
    """Poll `probe` until `predicate`. Returns the last observation, or None on timeout."""
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            return None
        time.sleep(interval_s)


def _paginate(client, op: str, key: str, **kwargs):
    """Every page of `op`, flattened on `key`, so our own resource is never missed."""
    try:
        pager = client.get_paginator(op)
    except Exception:  # noqa: BLE001 — no paginator modeled; fall back to one call
        return getattr(client, op)(**kwargs).get(key, [])
    out = []
    for page in pager.paginate(**kwargs):
        out.extend(page.get(key, []))
    return out


# ---- the network ----------------------------------------------------------------------------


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


# ---- the prober -----------------------------------------------------------------------------


def _as_bytes(arg) -> bytes:
    return arg if isinstance(arg, bytes) else str(arg).encode()


class _Prober:
    """The handler's ops in this process; arguments travel base64'd, since a Redis value is any bytes."""

    def __init__(self, label, fn):
        self.label = label
        self._fn = fn

    def resp(self, host, port, commands, tls=False) -> dict:
        """Run ``commands`` (a list of arg lists, each arg ``str`` or ``bytes``) and return the
        handler's result dict. Arguments are base64'd for the trip because the event is JSON and a
        Redis value is arbitrary bytes; the caller keeps the ORIGINAL commands for its messages."""
        return self._fn({"op": "resp", "host": host, "port": int(port), "tls": bool(tls),
                         "commands": [[base64.b64encode(_as_bytes(a)).decode() for a in c]
                                      for c in commands]})

    def fill(self, host, port, key_prefix, start, count, size, tls=False) -> dict:
        return self._fn({"op": "fill", "host": host, "port": int(port), "key_prefix": key_prefix,
                         "start": int(start), "count": int(count), "size": int(size),
                         "tls": bool(tls)})


def _dispatch_local(event: dict) -> dict:
    ns = _local_client()
    if event["op"] == "fill":
        return ns["_fill"](event["host"], event["port"], event["key_prefix"], event["start"],
                           event["count"], event["size"], tls=event.get("tls", False))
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


# ---- reading raw RESP replies ----------------------------------------------------------------


def _replies(result: dict, commands, *, source: str) -> list[bytes]:
    """The raw reply bytes for ``commands``, asserting one reply per command."""
    assert result.get("ok"), (
        f"[{source}] the probe did not complete: {result!r}. Commands sent: "
        f"{[list(c) for c in commands]!r}")
    raws = [base64.b64decode(r) for r in result.get("replies", [])]
    assert len(raws) == len(commands), (
        f"[{source}] the endpoint framed {len(raws)} of {len(commands)} replies. Commands sent: "
        f"{[list(c) for c in commands]!r}. Raw replies received: {raws!r}")
    return raws


def _resp_int(raw: bytes, *, source: str, cmd: str) -> int:
    """The integer in a RESP2 ``:<n>\\r\\n`` reply, asserted rather than crashing on garbage."""
    assert raw.startswith(b":") and raw.endswith(b"\r\n"), (
        f"[{source}] {cmd} must return a RESP integer reply (:<n>\\r\\n), got {raw!r}")
    try:
        return int(raw[1:-2])
    except ValueError:
        raise AssertionError(
            f"[{source}] {cmd} framed an integer reply but its payload is not an integer: {raw!r}. "
            f"A client's int conversion would raise on this") from None


def _resp_bulk(raw: bytes, *, source: str, cmd: str) -> bytes:
    """The payload of a RESP2 bulk-string reply; the null bulk string ``$-1`` is rejected."""
    assert raw.startswith(b"$"), (
        f"[{source}] {cmd} must return a RESP bulk string ($<len>\\r\\n<bytes>\\r\\n), got {raw!r}")
    head, _, rest = raw[1:].partition(b"\r\n")
    length = int(head)
    assert length >= 0, (
        f"[{source}] {cmd} returned the NULL bulk string {raw!r}, i.e. the key is ABSENT; there is "
        f"no payload to read")
    assert len(rest) == length + 2, (
        f"[{source}] {cmd} declared a {length}-byte bulk string but framed {len(rest) - 2} bytes: "
        f"{raw!r}")
    return rest[:-2]


def _bulk_expected(value: bytes) -> bytes:
    """The exact RESP2 bulk-string reply a faithful GET of ``value`` must produce, byte for byte."""
    return b"$%d\r\n%s\r\n" % (len(value), value)


def _resp_error_name(raw: bytes, *, source: str, cmd: str) -> str:
    """The error name out of a RESP2 error frame ``-NAME free text\\r\\n``, as an exact token."""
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


# ---- ElastiCache control-plane helpers -------------------------------------------------------


def _describe_cluster(ec, cluster_id: str, **extra):
    try:
        resp = ec.describe_cache_clusters(CacheClusterId=cluster_id, **extra)
    except ClientError as exc:
        if "NotFound" in _code_of(exc):
            return None
        raise
    items = resp.get("CacheClusters", [])
    return items[0] if items else None


# Returned by _cluster_endpoint when node info never populated, distinct from (None, None) so a wait
# that ran out is never graded as a data-plane gap.
_NODE_INFO_TIMEOUT = object()


def _cluster_endpoint(ec, cluster_id: str):
    """``(Address, Port)`` for the single cache node, or ``_NODE_INFO_TIMEOUT``.

    A timeout is provisioning latency; an available cluster with no endpoint is a data-plane gap.
    """
    node = _poll(lambda: _describe_cluster(ec, cluster_id, ShowCacheNodeInfo=True),
                 lambda c: bool((c or {}).get("CacheNodes")),
                 timeout_s=300, interval_s=10)
    if node is None:
        return _NODE_INFO_TIMEOUT
    nodes = node["CacheNodes"]
    assert len(nodes) == 1, f"asked for one cache node, DescribeCacheClusters reports {nodes!r}"
    endpoint = nodes[0].get("Endpoint") or {}
    return endpoint.get("Address"), endpoint.get("Port")


def _wait_cluster_available(ctx, ec, cluster_id: str) -> dict:
    got = _poll(lambda: _describe_cluster(ec, cluster_id),
                lambda c: c is not None and c.get("CacheClusterStatus") == "available",
                timeout_s=1200,
                interval_s=15)
    if got is None:
        raise _never_ready(
            f"cache cluster {cluster_id} did not reach 'available' within the bounded wait")
    return got


def _resolved_endpoint(ctx, ec, cluster_id: str) -> tuple[str, int]:
    endpoint = _cluster_endpoint(ec, cluster_id)
    if endpoint is _NODE_INFO_TIMEOUT:
        # Node info not yet populated is provisioning latency, not a data-plane verdict.
        raise _never_ready(
            f"cache cluster {cluster_id} reached 'available' but DescribeCacheClusters never "
            f"populated CacheNodes within the bounded wait")
    host, port = endpoint
    if not host or not port:
        raise _dp_fail(
            f"cluster {cluster_id} is 'available' but advertises no connectable endpoint "
            f"(Address={host!r} Port={port!r}); without an address there is no data plane")
    return ctx.endpoint_host(host, int(port))


def _delete_cluster(ec, cluster_id: str, timeout_s: float = 900):
    """Get the billable node deleting, retried through the `creating` state that refuses deletion.

    Returns at once if the node is already `deleting`, which the check body normally arranges.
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
            time.sleep(20)


def _teardown_cluster_now(ec, cluster_id: str) -> str:
    """Delete the node inside the check and return the status the API reported."""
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


def _wait_rg_available(ctx, ec, rg_id: str) -> dict:
    got = _poll(lambda: _describe_rg(ec, rg_id),
                lambda g: g is not None and g.get("Status") == "available",
                timeout_s=1500,
                interval_s=15)
    if got is None:
        raise _never_ready(
            f"replication group {rg_id} did not reach 'available' within the bounded wait")
    return got


def _delete_rg(ec, rg_id: str, timeout_s: float = 900):
    """Like `_delete_cluster`: returns at once for a group already `deleting`."""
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
            time.sleep(2)


def _teardown_rg_now(ec, rg_id: str) -> str:
    """Delete the replication group inside the check and return the reported status."""
    return ec.delete_replication_group(
        ReplicationGroupId=rg_id, RetainPrimaryCluster=False)["ReplicationGroup"]["Status"]
# ===== end helpers =====


_VALUE_BYTES = 64 * 1024
_BATCH = 1000
_HEADROOM_KEYS = 2000
_MAX_KEYS = 20000
_PROBE_BLOCK = 100


def _newest_redis_family(ec) -> tuple[str, str]:
    """``(engine_version, parameter_group_family)`` for the newest Redis the account can create.

    Derived, because the family must match the engine version and available engines change.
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


def _delete_parameter_group(ec, name: str, timeout_s: float = 420, interval_s: float = 2):
    """Bounded, idempotent teardown, retried while the group is still attached to a cluster."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            ec.delete_cache_parameter_group(CacheParameterGroupName=name)
            return
        except ClientError as exc:
            if _code_of(exc) == "CacheParameterGroupNotFound":
                return
            if _code_of(exc) != "InvalidCacheParameterGroupState" or time.monotonic() >= deadline:
                raise
        time.sleep(interval_s)


def _parameter_value(ec, group: str, name: str) -> str:
    """One parameter's value out of the group, paginated over hundreds of parameters."""
    params = _paginate(ec, "describe_cache_parameters", "Parameters",
                       CacheParameterGroupName=group)
    for p in params:
        if p.get("ParameterName") == name:
            return p.get("ParameterValue")
    raise AssertionError(
        f"parameter group {group!r} does not publish a {name!r} parameter at all; "
        f"{len(params)} parameters were returned")


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """A cluster whose parameter group sets maxmemory-policy=allkeys-lru reports it in INFO and,
    written past maxmemory, accepts every SET, reports evicted_keys and loses its oldest keys.
    """
    ec = ctx.client("elasticache")
    net = _private_network(ctx)
    subnet_group = _cache_subnet_group(ctx, ec, net)

    engine_version, family = _newest_redis_family(ec)

    pg = ctx.unique_name("sim2real-behav-ecevict-pg-")
    ec.create_cache_parameter_group(
        CacheParameterGroupName=pg,
        CacheParameterGroupFamily=family,
        Description="sim2real eviction policy under memory pressure",
        Tags=_RESOURCE_TAGS,
    )
    ctx.on_cleanup(lambda g=pg: _delete_parameter_group(ec, g))
    ec.modify_cache_parameter_group(
        CacheParameterGroupName=pg,
        ParameterNameValues=[{"ParameterName": "maxmemory-policy",
                              "ParameterValue": "allkeys-lru"}],
    )
    stored = _parameter_value(ec, pg, "maxmemory-policy")
    assert stored == "allkeys-lru", (
        f"the control plane reports maxmemory-policy={stored!r} in {pg!r} after modifying it to "
        f"'allkeys-lru'; the cluster below would be bound to the wrong policy")

    cluster_id = ctx.unique_name("sim2real-behav-ecevict-")
    try:
        created = ec.create_cache_cluster(
            CacheClusterId=cluster_id,
            Engine="redis",
            EngineVersion=engine_version,
            CacheNodeType=_NODE_TYPE,
            NumCacheNodes=1,
            Port=_REDIS_PORT,
            CacheParameterGroupName=pg,
            CacheSubnetGroupName=subnet_group,
            SecurityGroupIds=[net["sg_id"]],
            TransitEncryptionEnabled=False,
            Tags=_RESOURCE_TAGS,
        )["CacheCluster"]
    except ClientError as exc:
        if _code_of(exc) != "InsufficientCacheClusterCapacity":
            raise
        raise _no_capacity(
            f"no {_NODE_TYPE} capacity for subnet group {subnet_group}: {_msg_of(exc)}") from exc
    ctx.on_cleanup(lambda c=cluster_id: _delete_cluster(ec, c))
    assert created["CacheClusterStatus"] == "creating", (
        f"create_cache_cluster reported CacheClusterStatus={created['CacheClusterStatus']!r}, not "
        f"'creating'")

    cluster = _wait_cluster_available(ctx, ec, cluster_id)
    assert cluster.get("CacheParameterGroup", {}).get("CacheParameterGroupName") == pg, (
        f"the available cluster reports parameter group "
        f"{cluster.get('CacheParameterGroup')!r}, not the {pg!r} it was created with")
    host, port = _resolved_endpoint(ctx, ec, cluster_id)
    probe = _ready_prober(ctx, host, port, tls=False,
                         subject=f"cache cluster {cluster_id}")
    src = probe.label

    # ---- 1. the policy really crossed into the engine -----------------------------------------
    base_cmds = [["INFO", "memory"], ["INFO", "stats"], ["DBSIZE"]]
    base = _replies(probe.resp(host, port, base_cmds), base_cmds, source=src)

    policy = _info_text(base[0], "maxmemory_policy", source=src)
    assert policy == "allkeys-lru", (
        f"[{src}] INFO memory reports maxmemory_policy={policy!r}, but the cluster is bound to "
        f"parameter group {pg!r} which sets 'allkeys-lru'. The control plane accepted the parameter "
        f"and the running engine never received it — a parameter group stored as a record rather "
        f"than applied to the cache")
    maxmemory = _info_field(base[0], "maxmemory", source=src)
    assert maxmemory > 0, (
        f"[{src}] INFO memory reports maxmemory={maxmemory}, i.e. UNLIMITED. A managed cache node "
        f"has a fixed amount of RAM ({_NODE_TYPE}), so an unbounded maxmemory means the engine has "
        f"no eviction threshold at all and would be killed by the host instead of evicting")
    assert _info_field(base[1], "evicted_keys", source=src) == 0, (
        f"[{src}] a freshly provisioned node already reports a non-zero evicted_keys; nothing has "
        f"been written to it yet, so the counter below could not be attributed to this check")
    assert _resp_int(base[2], source=src, cmd="DBSIZE") == 0, (
        f"[{src}] a freshly provisioned node reports a non-empty DBSIZE "
        f"({base[2]!r}); the key accounting below assumes we are the only writer")

    # ---- 2. write until the engine itself says it evicted -------------------------------------
    ceiling = max(_BATCH, min(_MAX_KEYS, maxmemory // _VALUE_BYTES + _HEADROOM_KEYS))
    prefix = f"sim2real:fill:{cluster_id}:"
    written, evicted, batches = 0, 0, 0
    while written < ceiling:
        filled = probe.fill(host, port, prefix, written, min(_BATCH, ceiling - written),
                            _VALUE_BYTES)
        batches += 1
        assert filled.get("ok"), (
            f"[{src}] the bulk write stopped at key {written + filled.get('written', 0)} of "
            f"{ceiling}: {filled!r}. Under allkeys-lru an over-limit write must EVICT, not fail — an "
            f"-OOM or -MISCONF reply here is the policy not being honoured")
        assert filled["distinct_replies"] == {base64.b64encode(b"+OK\r\n").decode():
                                             filled["written"]}, (
            f"[{src}] not every SET in the batch starting at key {written} returned +OK; the "
            f"distinct raw replies were {filled['distinct_replies']!r} over {filled['written']} "
            f"writes. Under allkeys-lru a write past maxmemory must succeed by evicting something "
            f"else, so any other reply is the policy being ignored")
        written += filled["written"]
        stats = _replies(probe.resp(host, port, [["INFO", "stats"]]), [["INFO", "stats"]],
                         source=src)[0]
        evicted = _info_field(stats, "evicted_keys", source=src)
        if evicted > 0:
            break

    assert evicted > 0, (
        f"[{src}] {written} keys of {_VALUE_BYTES} bytes each ({written * _VALUE_BYTES} bytes over "
        f"{batches} batches) were written to a node whose own INFO reports maxmemory={maxmemory}, "
        f"and evicted_keys is still 0. Every write returned +OK, so the data was accepted and the "
        f"engine is neither evicting nor refusing — it is not accounting for memory at all")

    # ---- 3. the keyspace really shrank, and it shrank at the OLD end --------------------------
    oldest = list(range(0, _PROBE_BLOCK))
    newest = list(range(max(0, written - _PROBE_BLOCK), written))
    probe_cmds = ([["EXISTS", f"{prefix}{i}"] for i in oldest]
                  + [["EXISTS", f"{prefix}{i}"] for i in newest]
                  + [["DBSIZE"], ["INFO", "stats"]])
    seen = _replies(probe.resp(host, port, probe_cmds), probe_cmds, source=src)

    present_oldest = sum(1 for raw in seen[:len(oldest)] if raw == b":1\r\n")
    present_newest = sum(1 for raw in seen[len(oldest):len(oldest) + len(newest)] if raw == b":1\r\n")
    dbsize = _resp_int(seen[-2], source=src, cmd="DBSIZE")
    evicted = _info_field(seen[-1], "evicted_keys", source=src)

    assert dbsize < written, (
        f"[{src}] DBSIZE is {dbsize} after {written} keys were written and INFO reports "
        f"evicted_keys={evicted}; the two disagree. If keys were evicted the keyspace must be "
        f"smaller than what was put into it")
    assert evicted >= written - dbsize, (
        f"[{src}] {written - dbsize} of the {written} keys written are gone but INFO reports only "
        f"evicted_keys={evicted}. Keys disappeared for some reason other than eviction — nothing "
        f"here set an expiry and nothing deleted anything")
    assert present_oldest < len(oldest), (
        f"[{src}] all {len(oldest)} of the FIRST keys written are still present while INFO reports "
        f"evicted_keys={evicted}. Under allkeys-lru the least recently used keys are the ones that "
        f"go, and these are the least recently used by construction")
    assert present_newest > present_oldest, (
        f"[{src}] {present_newest} of the newest {len(newest)} keys survive against "
        f"{present_oldest} of the oldest {len(oldest)}. Under allkeys-lru eviction must fall on the "
        f"OLD end of the access order; a policy that drops the most recently written keys is not "
        f"LRU, and one that drops keys uniformly is not any recency policy at all")

    status = _teardown_cluster_now(ec, cluster_id)
    assert status == "deleting", (
        f"DeleteCacheCluster on {cluster_id} reported CacheClusterStatus={status!r}, not "
        f"'deleting'; a node that does not enter the deleting state keeps billing")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
