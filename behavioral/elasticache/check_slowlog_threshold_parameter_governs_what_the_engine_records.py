"""slowlog-threshold-parameter-governs-what-the-engine-records."""
from __future__ import annotations

import base64
import hashlib
import io
import ipaddress
import json
import random
import secrets
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "slowlog-threshold-parameter-governs-what-the-engine-records"
GROUP = "parameter-group"
SERVICES = ["elasticache"]

_REDIS_PORT = 6379
_NODE_TYPE = "cache.t3.micro"
# Bounded windows for the VPC to hold no interface before it is deleted: inside the check body,
# after the function and the node are gone, and on the registered-cleanup path.
_NET_DRAIN_S = 1800
_NET_CLEANUP_S = 1800

_SLOWLOG_THRESHOLD = "slowlog-log-slower-than"
_SLOWLOG_MAX_LEN = "slowlog-max-len"

# 0 = record every command. 10000000 microseconds = 10 seconds; nothing this check issues against a
# cache with a handful of keys comes close, so the slow log must stay empty.
_THRESHOLD_LOG_ALL = "0"
_THRESHOLD_LOG_NONE = "10000000"

_CLUSTER_AVAILABLE_BUDGET_S = 1200
# How long the engine may take to pick up an `immediate` parameter. Bounded, and it RAISES.
_PROPAGATION_BUDGET_S = 180


# The RESP2 codec, the DNS prober and the route-lookup helper live in _HANDLER_SRC below, the source
# of the Lambda deployment package. The outside probe compiles the same string (see _local_client),
# so both vantage points run byte-identical client code.

_HANDLER_SRC = r'''"""In-VPC probe executed by AWS Lambda inside the ElastiCache cluster's VPC.

Deliberately DUMB: it opens sockets, returns raw bytes, and makes **no assertions**. Every
assertion lives in the check, for three reasons:

1. The check's own assertions decide the verdict. An assertion that fires inside the Lambda reports as
   `FunctionError: Unhandled`, and the interesting bytes are then only in the function's log
   group -- a place the corpus never reads.
2. Raw reply bytes are the whole point (`$-1` vs `$0\\r\\n\\r\\n`, `-READONLY` vs `-ERR`).
   Anything that parses them into a Python value has already destroyed the evidence.
3. Changing an assertion must not require redeploying a function. The handler's contract is
   "commands in, raw replies out" and it is stable.

Two operations:

  {"op": "selftest", "nonce": <hex>, "resolver": "10.20.0.2", "probe_host": <host|null>,
   "probe_port": <int>, "dns_name": "amazonaws.com"}
      -> evidence that (a) THIS code executed and (b) it executed with a network vantage point
         inside the caller's VPC.

  {"op": "sessions", "sessions": [{"host":.., "port":.., "tls":bool, "commands":[[..],..]}, ..]}
      -> {"ok": true, "results": [{"ok":.., "stage":.., "replies":[b64,..], ..}, ..]}

         One FRESH CONNECTION per session, run in list order. That is what lets one invoke speak
         to two different endpoints (a primary and a replica) or to the same endpoint as two
         different authenticated identities, with no ambiguity about which socket produced which
         reply -- and connection identity is load-bearing for both: Redis binds AUTH state and
         the read-only refusal to the connection, not to the request.

NEVER raises out of `handler`: an exception surfaces as `FunctionError` and costs the check the
structured evidence it needs to attribute the failure. Every failure is a return value.

Pure stdlib on purpose -- a RESP2 framer, a DNS framer and a route lookup are all stdlib, so the
deployment package is one file with no dependency and no layer.
"""

from __future__ import annotations

import base64
import hashlib
import os
import random
import socket
import ssl
import struct
import sys
import time

_CONNECT_TIMEOUT_S = 10
_IO_TIMEOUT_S = 15
_DNS_TIMEOUT_S = 3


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


def _dns_query(resolver: str, name: str, timeout: float = _DNS_TIMEOUT_S) -> tuple[int, int]:
    """One hand-framed DNS A query straight at ``resolver``. Returns ``(rcode, ancount)``.

    Hand-framed rather than `socket.gethostbyname` because THE RESOLVER IS THE SUBJECT: this must
    go to the address the caller nominated (the VPC's CIDR base + 2, where the Route 53 Resolver
    lives) and not to whatever `/etc/resolv.conf` says. That address is answerable ONLY from
    inside that VPC and needs no NAT gateway and no internet route, which makes a reply from it
    the cheapest available proof of VPC attachment.

    The datagram we accept is validated on three counts, not one: it came from the resolver we
    nominated (the socket is unconnected, so the kernel would otherwise hand back a datagram from
    ANY source), it is a response rather than a stray query, and it carries our transaction id.
    Non-matching datagrams are SKIPPED rather than fatal until the deadline -- rejecting outright
    would let a stray or duplicated datagram arriving first discard the legitimate reply behind it
    and report "not in the VPC" for a network that is in fact attached.
    """
    qid = random.randrange(1, 0xFFFF)
    header = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    qname = b"".join(
        bytes([len(p)]) + p for p in (lbl.encode() for lbl in name.split("."))
    ) + b"\x00"
    packet = header + qname + struct.pack(">HH", 1, 1)

    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    deadline = time.monotonic() + timeout
    try:
        s.sendto(packet, (resolver, 53))
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ValueError(f"no DNS reply from {resolver} matching id {qid} within {timeout}s")
            s.settimeout(remaining)
            data, addr = s.recvfrom(4096)
            if addr[0] != resolver or len(data) < 12:
                continue
            rid, flags, _qd, ancount, _ns, _ar = struct.unpack(">HHHHHH", data[:12])
            if rid != qid or not flags & 0x8000:  # transaction id, then the QR bit
                continue
            return flags & 0x000F, ancount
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
    raw = socket.create_connection((host, int(port)), timeout=_CONNECT_TIMEOUT_S)
    raw.settimeout(_IO_TIMEOUT_S)
    if not tls:
        return raw, None, None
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

    Raw bytes on purpose -- the semantics live in the framing (`+OK` vs `-READONLY ...` vs `$-1`
    vs `$0\\r\\n\\r\\n` vs `:-2`), and any client library normalises all of those into
    `None` / `''` / an exception class and hides both of the most consequential Redis emulation
    bugs: conflating "key absent" with "key present and empty", and conflating one error class
    with another.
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
        byte that is not a RESP type at all). The bytes read so far are still returned -- never
        discarded and never raised -- because those bytes ARE the finding and the check's
        assertion prints them. The caller must stop issuing commands after a False, since the
        stream is now desynchronised.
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
        if kind == b"*":
            # A flat array of bulk strings / integers, which is what CONFIG GET, SLOWLOG GET and
            # ROLE answer with. Framed here rather than declared "not understood" because the
            # payload is the evidence; a nested element makes the whole reply not-understood, and
            # the caller stops -- it never guesses.
            try:
                count = int(first[1:-2])
            except ValueError:
                return first, False
            if count < 0:
                return first, True
            out = [first]
            for _ in range(count):
                el = self._line()
                if el[:1] == b"$":
                    try:
                        ln = int(el[1:-2])
                    except ValueError:
                        return b"".join(out) + el, False
                    out.append(el if ln < 0 else el + self._exact(ln + 2))
                elif el[:1] in (b"+", b"-", b":"):
                    out.append(el)
                else:
                    return b"".join(out) + el, False
            return b"".join(out), True
        return first, False


def _run_session(spec) -> dict:
    """One fresh connection; the session's commands in order; raw replies, base64'd.

    Serial, never pipelined: each reply is read to completion before the next command is sent, so
    a reply can never be attributed to the wrong command.

    The endpoint arrives as a DNS name (ElastiCache hands back an `Address`). For a plaintext
    session it is resolved ONCE here and only the literal is passed on, for two reasons:
    `_route_source_ip` is only the free, non-blocking route lookup it claims to be when given a
    literal, and resolving once stops the name being looked up a second time and reaching a
    different address than the one whose route we measured. A TLS session connects BY NAME, the server
    name it sends, so it keeps the name.
    """
    host = spec["host"]
    port = int(spec["port"])
    tls = bool(spec.get("tls"))
    commands = spec.get("commands") or []
    label = spec.get("label")

    try:
        ip = socket.gethostbyname(host)
    except OSError as exc:
        # A name that will not resolve is its own answer, and a distinct one: the endpoint was
        # published but nothing backs it in DNS.
        return {
            "ok": False, "stage": "resolve", "label": label, "host": host,
            "errno": getattr(exc, "errno", None), "error": f"{type(exc).__name__}: {exc}",
            "src_ip": None, "src_ip_error": None, "tls_mode": None, "tls_error": None,
            "replies": [],
        }

    src_ip, src_err = None, None
    try:
        src_ip = _route_source_ip(ip, port)
    except OSError as exc:
        src_err = f"{type(exc).__name__}: errno={exc.errno} {exc}"

    try:
        sock, tls_mode, tls_err = _open(host if tls else ip, port, tls)
    except (OSError, socket.timeout, ssl.SSLError) as exc:
        return {
            "ok": False, "stage": "connect", "label": label, "host": host,
            "errno": getattr(exc, "errno", None), "error": f"{type(exc).__name__}: {exc}",
            "src_ip": src_ip, "src_ip_error": src_err, "tls_mode": None, "tls_error": None,
            "replies": [],
        }

    conn = _Resp(sock)
    replies, stopped_at, framing_ok = [], None, True
    try:
        for i, cmd in enumerate(commands):
            rawreply, understood = conn.call(*cmd)
            replies.append(base64.b64encode(rawreply).decode())
            if not understood:
                framing_ok, stopped_at = False, i
                break
    except (OSError, socket.timeout, ConnectionError, ssl.SSLError) as exc:
        return {
            "ok": False, "stage": "io", "label": label, "host": host,
            "errno": getattr(exc, "errno", None), "error": f"{type(exc).__name__}: {exc}",
            "src_ip": src_ip, "src_ip_error": src_err, "tls_mode": tls_mode,
            "tls_error": tls_err, "replies": replies, "stopped_at": len(replies),
        }
    finally:
        conn.close()

    return {
        "ok": True, "stage": "framing" if not framing_ok else "complete", "label": label,
        "host": host, "framing_understood": framing_ok, "stopped_at": stopped_at,
        "src_ip": src_ip, "src_ip_error": src_err, "tls_mode": tls_mode, "tls_error": tls_err,
        "replies": replies,
    }


def _sessions(specs) -> dict:
    return {"ok": True, "results": [_run_session(s) for s in specs]}


# ---------------------------------------------------------------- entry point


def _selftest(event: dict) -> dict:
    """Prove (a) this code ran and (b) it ran inside the caller's VPC.

    (a) is the nonce digest. A target that accepts `CreateFunction` and `Invoke` but does not
    execute the zip cannot produce sha256 over a value it never saw. The digest covers the OTHER
    reported fields too, so a target that runs the code and then rewrites the response
    invalidates its own proof.

    (b) is two independent signals, because neither is conclusive alone:
        `src_ip`  the address a packet to an in-VPC target would leave from. The check tests it
                  against the CIDR of the VPC it passed in `VpcConfig`.
        `rcode`   a DNS answer from the VPC resolver at CIDR-base+2, an address that only exists
                  inside that VPC.
    """
    nonce = str(event.get("nonce", ""))
    resolver = event.get("resolver")
    probe_host = event.get("probe_host") or resolver
    probe_port = int(event.get("probe_port", 53))

    src_ip, src_err = None, None
    if probe_host:
        try:
            src_ip = _route_source_ip(probe_host, probe_port)
        except OSError as exc:
            src_err = f"{type(exc).__name__}: errno={exc.errno} {exc}"

    rcode, ancount, dns_err = None, None, None
    if resolver:
        try:
            rcode, ancount = _dns_query(resolver, event.get("dns_name") or "amazonaws.com")
        except Exception as exc:  # noqa: BLE001 -- every failure is a return value, never a raise
            dns_err = f"{type(exc).__name__}: {exc}"

    return {
        "ok": True,
        "nonce": nonce,
        # Same f-string on both sides. JSON `null` renders as "None" in Python, which is why the
        # check must recompute from the DECODED values rather than from what it sent.
        "proof": hashlib.sha256(f"{nonce}|{src_ip}|{rcode}".encode()).hexdigest(),
        "src_ip": src_ip,
        "src_ip_error": src_err,
        "resolver": resolver,
        "resolver_rcode": rcode,
        "resolver_ancount": ancount,
        "resolver_error": dns_err,
        "runtime": {
            "python": sys.version.split()[0],
            "function": os.environ.get("AWS_LAMBDA_FUNCTION_NAME"),
            "exec_env": os.environ.get("AWS_EXECUTION_ENV"),
            "region": os.environ.get("AWS_REGION"),
        },
    }


def handler(event, context):  # noqa: ARG001 -- Lambda signature
    op = (event or {}).get("op")
    try:
        if op == "selftest":
            return _selftest(event)
        if op == "sessions":
            return _sessions(event["sessions"])
        return {"ok": False, "stage": "dispatch", "error": f"unknown op {op!r}"}
    except Exception as exc:  # noqa: BLE001 -- see the module docstring: never raise
        import traceback

        return {
            "ok": False, "stage": "handler", "error": f"{type(exc).__name__}: {exc}",
            "traceback": traceback.format_exc()[-1200:],
        }
'''

_LOCAL_NS: dict = {}


def _local_client() -> dict:
    """Compile _HANDLER_SRC in THIS process and return its namespace, so the outside and in-VPC
    vantage points drive `_sessions` from the same bytes."""
    if not _LOCAL_NS:
        exec(compile(_HANDLER_SRC, "<invpc-handler>", "exec"), _LOCAL_NS)  # noqa: S102
    return _LOCAL_NS


# ---- verdict constructors ------------------------------------------------------------------

# Data-plane FAIL marker. Load-bearing: the failure message interpolates the probe's errno text
# (`Connection refused`, `Read timed out`), which would otherwise read as an environment error.
DATAPLANE_MARKER = "DATAPLANE_UNIMPLEMENTED"


def _dp_fail(msg: str) -> AssertionError:
    """The data-plane FAIL, neither a Skip nor an environment error. Returned rather than raised so
    a call site keeps its `from exc` chaining."""
    return AssertionError(f"{DATAPLANE_MARKER}: {msg}")


def _never_ready(msg: str):
    """A resource the target accepted and never brought to its ready state within the budget."""
    return AssertionError(msg)


def _no_executor(msg: str):
    """The in-VPC executor is unusable, so this run measured nothing and records no verdict."""
    return AssertionError(f"the in-VPC executor is unusable, so this run measured nothing: {msg}")


def _no_capacity(msg: str):
    """InsufficientCacheClusterCapacity: the account ran out of the node type; the endpoint was never
    advertised, so this is not a data-plane failure."""
    return AssertionError(msg)


# ---- error-code helpers ---------------------------------------------------------------------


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


def _error_code(call) -> str:
    """The error code `call` raises. RAISES on unexpected success -- never returns a falsy
    sentinel."""
    try:
        result = call()
    except ClientError as exc:
        return _code_of(exc)
    raise AssertionError(
        f"the call was expected to be REFUSED and instead succeeded, returning {result!r}"
    )


def _poll(probe, predicate, *, timeout_s: float, interval_s: float):
    """Poll `probe` until `predicate`. Returns the last matching observation, or None on timeout,
    so the caller decides the verdict."""
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            return None
        time.sleep(interval_s)


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s so the poll fails
    with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


def _paginate(client, op: str, key: str, **kwargs):
    """Every page of `op`, flattened on `key`: an account may hold other resources, so one
    un-paginated Describe can miss our own."""
    try:
        pager = client.get_paginator(op)
    except Exception:  # noqa: BLE001 -- no paginator modeled; fall back to one call
        return getattr(client, op)(**kwargs).get(key, [])
    out = []
    for page in pager.paginate(**kwargs):
        out.extend(page.get(key, []))
    return out


# ---- the reusable executor network ----------------------------------------------------------
#
# VPC + subnets + security group + cache subnet group are all FREE, and a Lambda with VpcConfig
# leaves a requester-managed Hyperplane ENI holding the subnet for up to ~20 minutes after the
# function is deleted. So the network is looked up by tag and REUSED rather than rebuilt and torn
# down: the ENI drain then blocks nothing, and Lambda reuses the ENI for the same
# (subnets, security-groups) tuple, which also removes ~60-90s of first-ENI latency per run.

_INFRA_TAG_KEY = "sim2real:infra"
_INFRA_TAG_VALUE = "invpc-executor"

_MANAGED_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
    {"Key": _INFRA_TAG_KEY, "Value": _INFRA_TAG_VALUE},
]

# Grants ec2:CreateNetworkInterface / DescribeNetworkInterfaces / DeleteNetworkInterface AND the
# CloudWatch Logs actions of AWSLambdaBasicExecutionRole. Without the EC2 half, CreateFunction
# with VpcConfig is REJECTED synchronously.
_VPC_ACCESS_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaVPCAccessExecutionRole"

# A lost race to create the shared executor subnet, as opposed to a real failure. Both racers
# derive the same deterministic CIDR from the same VPC, so the loser's job is to adopt.
_SUBNET_RACE_LOST = frozenset({"InvalidSubnet.Conflict", "InvalidSubnetRange.Conflict"})

# Error codes that must never be read as "this target cannot tag-filter". Throttling and
# authorization failures say nothing about filter support, and treating them as a miss is what
# turns one failing Describe into a new retained VPC per run.
_DESCRIBE_MUST_NOT_SWALLOW = frozenset({
    "RequestLimitExceeded", "Throttling", "ThrottlingException", "TooManyRequestsException",
    "UnauthorizedOperation", "AccessDenied", "AccessDeniedException", "AuthFailure",
    "OptInRequired", "RequestExpired", "InvalidClientTokenId", "UnrecognizedClientException",
})


def _tag_filter():
    return [{"Name": f"tag:{_INFRA_TAG_KEY}", "Values": [_INFRA_TAG_VALUE]}]


def _has_self_ingress(ec2, sg_id: str, port: int) -> bool:
    """Does sg_id already admit `port` FROM ITSELF? Matched on the group pair, not on a CIDR: only
    the self-reference proves the packets came from an ENI we attached."""
    groups = _paginate(ec2, "describe_security_groups", "SecurityGroups", GroupIds=[sg_id])
    for perm in (groups[0].get("IpPermissions", []) if groups else []):
        if perm.get("IpProtocol") != "tcp":
            continue
        lo, hi = perm.get("FromPort"), perm.get("ToPort")
        if lo is None or hi is None or not (lo <= port <= hi):
            continue
        if any(p.get("GroupId") == sg_id for p in perm.get("UserIdGroupPairs", [])):
            return True
    return False


def _ensure_self_ingress(ec2, sg_id: str, port: int) -> None:
    """Authorize the self-referencing rule on `port` unless it is already there. Idempotent: a
    reused network left without the rule would otherwise never connect on the cache port."""
    if _has_self_ingress(ec2, sg_id, port):
        return
    try:
        ec2.authorize_security_group_ingress(
            GroupId=sg_id,
            IpPermissions=[{
                "IpProtocol": "tcp", "FromPort": port, "ToPort": port,
                "UserIdGroupPairs": [{
                    "GroupId": sg_id,
                    "Description": "in-VPC executor to cache node, same security group only",
                }],
            }],
        )
    except ClientError as exc:
        # Two runs racing on the same reused group: the loser's rule is the rule we wanted.
        if _code_of(exc) != "InvalidPermission.Duplicate":
            raise
    assert _has_self_ingress(ec2, sg_id, port), (
        f"{sg_id} still does not admit tcp/{port} from itself after authorizing; the round trip "
        f"below could not have distinguished this from a broken cache data plane"
    )


def _ensure_dns_attributes(ec2, vpc_id: str) -> None:
    """Turn on both DNS attributes, on a reused VPC as well as a new one. `EnableDnsHostnames`
    defaults off, and the VPC resolver at CIDR-base+2 is one of the two in-VPC proofs."""
    for attr in ("EnableDnsSupport", "EnableDnsHostnames"):
        ec2.modify_vpc_attribute(VpcId=vpc_id, **{attr: {"Value": True}})


def _tagged_subnets(ec2, vpc_id: str) -> list:
    return _paginate(
        ec2, "describe_subnets", "Subnets",
        Filters=_tag_filter() + [{"Name": "vpc-id", "Values": [vpc_id]}],
    )


def _usable_azs(ec2, want: int = 2) -> list[str]:
    """`want` availability zones this account can actually place a subnet in.

    ElastiCache publishes no per-AZ node-type offerings, so two zones go into the subnet group and
    ElastiCache chooses. Never a hardcoded zone name: AZ names are per-account aliases."""
    zones = _paginate(
        ec2, "describe_availability_zones", "AvailabilityZones",
        Filters=[
            {"Name": "state", "Values": ["available"]},
            {"Name": "opt-in-status", "Values": ["opt-in-not-required"]},
        ],
    )
    names = sorted(z["ZoneName"] for z in zones)
    assert len(names) >= 1, (
        f"no available, non-opt-in availability zone in {ec2.meta.region_name!r}: {zones!r}; "
        f"this region cannot host the in-VPC executor"
    )
    return names[:want]


def _ensure_subnets(ec2, vpc_id: str, cidr: str, existing: list, want: int = 2) -> list[str]:
    """The executor subnets, completed to `want` DISTINCT availability zones. Zones are counted, not
    subnets, so a half-built single-AZ network is healed; `want` is a ceiling, not a floor."""
    subnet_ids = [s["SubnetId"] for s in existing]
    azs_used = {s.get("AvailabilityZone") for s in existing} - {None}
    octets_used = {int(s["CidrBlock"].split(".")[2]) for s in existing if s.get("CidrBlock")}
    for az in _usable_azs(ec2, want):
        if len(azs_used) >= want:
            break
        if az in azs_used:
            continue
        octet = next(i for i in range(1, 255) if i not in octets_used)
        try:
            subnet_ids.append(
                ec2.create_subnet(
                    VpcId=vpc_id,
                    CidrBlock=f"10.{cidr.split('.')[1]}.{octet}.0/24",
                    AvailabilityZone=az,
                    TagSpecifications=[{"ResourceType": "subnet", "Tags": _MANAGED_TAGS}],
                )["Subnet"]["SubnetId"]
            )
        except ClientError as exc:
            # Two checks racing in the same account both tie-break to the lowest VpcId, so both
            # compute the same deterministic CIDR and the loser gets a conflict. Adopt the winner's
            # subnets rather than failing the run.
            if _code_of(exc) not in _SUBNET_RACE_LOST:
                raise
            return sorted(s["SubnetId"] for s in _tagged_subnets(ec2, vpc_id)) or subnet_ids
        azs_used.add(az)
        octets_used.add(octet)
    assert subnet_ids, f"created no subnet in {vpc_id}"
    return sorted(subnet_ids)


def _ensure_security_group(ctx, ec2, vpc_id: str, existing: list, port: int) -> str:
    """The executor security group, created if absent, always carrying the self-ingress rule.

    The Lambda ENI and the cache node share this ONE group whose only ingress admits the cache port
    from the group itself, so a successful connect proves the packets came from our ENI."""
    sg_id = (
        sorted(g["GroupId"] for g in existing)[0]
        if existing
        else ec2.create_security_group(
            GroupName=ctx.unique_name("sim2real-behav-invpc-sg-"),
            Description="sim2real in-VPC executor: Lambda ENI + ElastiCache node, self-referencing",
            VpcId=vpc_id,
            TagSpecifications=[{"ResourceType": "security-group", "Tags": _MANAGED_TAGS}],
        )["GroupId"]
    )
    _ensure_self_ingress(ec2, sg_id, port)
    return sg_id



def _create_infra_network(ctx, ec2, port: int) -> dict:
    """Build this run's executor VPC, teardown registered at once. Everything inside it goes through
    the `_ensure_*` helpers; `_teardown_network` deletes it once the VPC holds no interface."""
    # A randomized second octet makes the "is the executor's source address inside our VPC"
    # assertion sharp (a target with a flat network is vanishingly unlikely to hand out an address
    # in 10.<random>.0.0/16). Overlapping VPC CIDRs are legal, so this is about evidence quality.
    cidr = f"10.{random.randrange(20, 250)}.0.0/16"
    vpc_id = ec2.create_vpc(
        CidrBlock=cidr,
        TagSpecifications=[{"ResourceType": "vpc", "Tags": _MANAGED_TAGS}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda v=vpc_id: _teardown_network(ec2, v, timeout_s=_NET_CLEANUP_S))
    _ensure_dns_attributes(ec2, vpc_id)
    return {
        "vpc_id": vpc_id,
        "cidr": cidr,
        "resolver": str(ipaddress.ip_network(cidr).network_address + 2),
        "subnet_ids": _ensure_subnets(ec2, vpc_id, cidr, []),
        "sg_id": _ensure_security_group(ctx, ec2, vpc_id, [], port),
        "created": True,
    }



def _wait_cluster_gone(ec, cluster_id: str, timeout_s: float = 1200, interval_s: float = 2):
    """Poll until DescribeCacheClusters no longer finds the node. Raises on timeout."""
    deadline = time.monotonic() + timeout_s
    while True:
        current = _describe_cluster(ec, cluster_id)
        if current is None:
            return
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"cache cluster {cluster_id} is still listed {timeout_s}s after DeleteCacheCluster, "
                f"status {current.get('CacheClusterStatus')!r}")
        time.sleep(interval_s)


def _teardown_network(ec2, vpc_id: str, *, timeout_s: float, interval_s: float = 2):
    """Delete every non-default security group, every subnet and then the VPC itself, waiting
    (bounded) for the asynchronously released Lambda and cache ENIs. Raises naming what still holds
    the VPC when the window closes."""
    vpc_filter = [{"Name": "vpc-id", "Values": [vpc_id]}]
    deadline = time.monotonic() + timeout_s
    while True:
        enis = _paginate(ec2, "describe_network_interfaces", "NetworkInterfaces", Filters=vpc_filter)
        blocked = [f"{e['NetworkInterfaceId']}:{e.get('InterfaceType') or e.get('Description', '')[:40]}"
                   for e in enis]
        if not enis:
            groups = [g for g in _paginate(ec2, "describe_security_groups", "SecurityGroups",
                                           Filters=vpc_filter) if g.get("GroupName") != "default"]
            subnets = _paginate(ec2, "describe_subnets", "Subnets", Filters=vpc_filter)
            # A group referenced by another group's rule answers DependencyViolation until the
            # referencing group is gone, so each delete is attempted on its own and retried.
            for kind, op, ident in ([("sg", "delete_security_group", {"GroupId": g["GroupId"]})
                                     for g in groups]
                                    + [("subnet", "delete_subnet", {"SubnetId": n["SubnetId"]})
                                       for n in subnets]
                                    + [("vpc", "delete_vpc", {"VpcId": vpc_id})]):
                try:
                    getattr(ec2, op)(**ident)
                except ClientError as exc:
                    code = exc.response.get("Error", {}).get("Code", "")
                    if kind == "vpc" and code == "InvalidVpcID.NotFound":
                        return
                    if code.endswith(".NotFound"):
                        continue
                    if code != "DependencyViolation":
                        raise
                    blocked.append(f"{kind}:{next(iter(ident.values()))}")
                    continue
                if kind == "vpc":
                    return
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"VPC {vpc_id} could not be deleted within {timeout_s}s; still held by "
                f"{blocked!r}")
        time.sleep(interval_s)


def _wait_rg_gone(ec, rg_id: str, timeout_s: float = 1500, interval_s: float = 2):
    """Poll until DescribeReplicationGroups no longer finds the group. Raises on timeout."""
    deadline = time.monotonic() + timeout_s
    while True:
        current = _describe_rg(ec, rg_id)
        if current is None:
            return
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"replication group {rg_id} is still listed {timeout_s}s after "
                f"DeleteReplicationGroup, status {current.get('Status')!r}")
        time.sleep(interval_s)


def _ensure_cache_subnet_group(ctx, ec, net: dict) -> str:
    """The cache subnet group over this run's executor subnets, deleted on teardown."""
    name = f"sim2real-invpc-{net['vpc_id']}"[:255]
    try:
        existing = ec.describe_cache_subnet_groups(CacheSubnetGroupName=name)
        found = (existing.get("CacheSubnetGroups") or [None])[0]
        if found:
            # Complete, don't merely find. A group built while the network still had one subnet
            # stays single-AZ even after _ensure_subnets heals the network to two, which would
            # silently defeat the two-AZ capacity mitigation.
            have = {s["SubnetIdentifier"] for s in found.get("Subnets", [])}
            want = set(net["subnet_ids"])
            if want - have:
                ec.modify_cache_subnet_group(
                    CacheSubnetGroupName=name, SubnetIds=sorted(have | want)
                )
            return name
    except ClientError as exc:
        if _code_of(exc) != "CacheSubnetGroupNotFound":
            raise
    try:
        ec.create_cache_subnet_group(
            CacheSubnetGroupName=name,
            CacheSubnetGroupDescription="sim2real in-VPC executor network",
            SubnetIds=net["subnet_ids"],
            Tags=_MANAGED_TAGS,
        )
    except ClientError as exc:
        # The name is derived from this run's VPC id, so a group by that name is this run's.
        if _code_of(exc) != "CacheSubnetGroupAlreadyExists":
            raise
        return name
    ctx.on_cleanup(lambda n=name: _delete_cache_subnet_group(ec, n))
    return name


def _delete_cache_subnet_group(ec, name: str, timeout_s: float = 300, interval_s: float = 2):
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            ec.delete_cache_subnet_group(CacheSubnetGroupName=name)
            return
        except ClientError as exc:
            if _code_of(exc) == "CacheSubnetGroupNotFound":
                return
            if _code_of(exc) != "CacheSubnetGroupInUse" or time.monotonic() >= deadline:
                raise
        time.sleep(interval_s)


# ---- the executor: role + function ---------------------------------------------------------


_LAMBDA_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}

_ROLE_NOT_READY = ("cannot be assumed", "does not have permissions", "CreateNetworkInterface")


def _vpc_exec_role_arn(ctx) -> str:
    """An execution role that can create ENIs, created per run and deleted on teardown."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-behav-invpc-role-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(_LAMBDA_TRUST),
        Description="sim2real in-VPC data-plane executor",
        Tags=_MANAGED_TAGS,
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _delete_role(iam, name))
    iam.attach_role_policy(RoleName=name, PolicyArn=_VPC_ACCESS_POLICY)
    return arn


def _delete_role(iam, name: str):
    try:
        for p in _paginate(iam, "list_attached_role_policies", "AttachedPolicies", RoleName=name):
            iam.detach_role_policy(RoleName=name, PolicyArn=p["PolicyArn"])
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if _code_of(exc) not in ("NoSuchEntity", "NoSuchEntityException"):
            raise


def _make_zip(src: str, filename: str = "index.py") -> bytes:
    """The whole deployment package: one stdlib-only file, no dependency, no layer."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(filename, src)
    return buf.getvalue()


def _deploy_executor(ctx, lam, net: dict, role_arn: str) -> tuple[str, dict]:
    """CreateFunction with VpcConfig, retried through IAM propagation, then wait Active.

    A role created seconds ago is not yet visible to Lambda, and CreateFunction rejects it with
    InvalidParameterValueException; that is transient, not a verdict."""
    name = ctx.unique_name("sim2real-behav-invpc-fn-")
    kwargs = dict(
        FunctionName=name,
        Runtime="python3.12",
        Handler="index.handler",
        Role=role_arn,
        Code={"ZipFile": _make_zip(_HANDLER_SRC)},
        MemorySize=256,
        Timeout=120,
        VpcConfig={"SubnetIds": net["subnet_ids"], "SecurityGroupIds": [net["sg_id"]]},
        Tags={t["Key"]: t["Value"] for t in _MANAGED_TAGS},
    )
    deadline = time.monotonic() + 120
    while True:
        try:
            lam.create_function(**kwargs)
            break
        except ClientError as exc:
            msg = _msg_of(exc)
            transient = _code_of(exc) == "InvalidParameterValue" and any(
                s in msg for s in _ROLE_NOT_READY
            )
            if not transient or time.monotonic() >= deadline:
                raise _no_executor(
                    f"CreateFunction with VpcConfig={kwargs['VpcConfig']!r} was rejected: "
                    f"{_code_of(exc)}: {msg}",
                ) from exc
            time.sleep(2)
    ctx.on_cleanup(lambda: _delete_function(ctx, lam, name))

    last = _poll(
        lambda: lam.get_function_configuration(FunctionName=name),
        lambda c: c.get("State") in ("Active", "Failed"),
        timeout_s=_budget_s(ctx, 300),
        interval_s=2,
    )
    if last is None:
        if _budget_spent(ctx):
            raise TimeoutError(f"the in-VPC executor {name} reaching State=Active: the run budget "
                               f"ended first; not graded")
        raise _never_ready(
            f"the in-VPC executor {name} did not reach State=Active within the bounded wait (a "
            f"first Hyperplane ENI in a fresh subnet/security-group pair is the slow part)",
        )
    if last["State"] != "Active":
        raise _no_executor(
            f"{name} entered State={last['State']!r}: {last.get('StateReason')!r}",
        )
    return name, (last.get("VpcConfig") or {})


def _delete_function(ctx, lam, name: str):
    """Delete the function and its log group. Returns immediately -- Lambda releases the Hyperplane
    ENI asynchronously, and `_teardown_network` waits for it."""
    for fn in (
        lambda: lam.delete_function(FunctionName=name),
        lambda: ctx.client("logs").delete_log_group(logGroupName=f"/aws/lambda/{name}"),
    ):
        try:
            fn()
        except ClientError as exc:
            if _code_of(exc) != "ResourceNotFound":
                raise


def _invoke(ctx, lam, fn: str, payload: dict) -> dict:
    """One synchronous Invoke, returning the decoded handler result. The handler never raises, so a
    FunctionError or non-200 StatusCode means the executor is unusable, not an ElastiCache verdict."""
    resp = lam.invoke(
        FunctionName=fn, InvocationType="RequestResponse", Payload=json.dumps(payload).encode()
    )
    raw = resp["Payload"].read()
    if resp.get("FunctionError") or resp.get("StatusCode") != 200:
        raise _no_executor(
            f"Invoke of {fn} returned StatusCode={resp.get('StatusCode')!r} "
            f"FunctionError={resp.get('FunctionError')!r}: {raw[:600]!r}",
        )
    try:
        out = json.loads(raw)
    except ValueError as exc:
        raise _no_executor(
            f"Invoke of {fn} returned a body that is not JSON: {raw[:600]!r}",
        ) from exc
    if not isinstance(out, dict):
        raise _no_executor(
            f"Invoke of {fn} returned {type(out).__name__}, not the handler's object: {out!r}",
        )
    return out


# ---- THE CONTROL STEP ----------------------------------------------------------------------


def _prove_executor_in_vpc(ctx, lam, fn: str, net: dict) -> tuple[dict, bool, str]:
    """Run the selftest BEFORE anything billable exists and decide whether the instrument is inside
    the VPC: the code ran (a nonce digest) and it ran in our VPC (source IP in our CIDR, or any
    reply from the VPC resolver at CIDR-base+2). Returns (evidence, in_vpc, reason)."""
    nonce = secrets.token_hex(16)
    ev = _invoke(ctx, lam, fn, {
        "op": "selftest", "nonce": nonce, "resolver": net["resolver"],
        "probe_host": net["resolver"], "probe_port": 53, "dns_name": "amazonaws.com",
    })

    # --- claim 1: our code executed -----------------------------------------------------
    expected = hashlib.sha256(
        f"{nonce}|{ev.get('src_ip')}|{ev.get('resolver_rcode')}".encode()
    ).hexdigest()
    if ev.get("nonce") != nonce or ev.get("proof") != expected:
        raise _no_executor(
            f"the invoke returned {ev!r}, which does not carry sha256 over the nonce {nonce!r} "
            f"bound to the network fields it reported (expected proof {expected!r}); the target "
            f"accepted CreateFunction and Invoke but did not execute the package",
        )

    # --- claim 2: it executed inside the VPC we asked for -------------------------------
    signals = []
    src_ip = ev.get("src_ip")
    if src_ip:
        try:
            if ipaddress.ip_address(src_ip) in ipaddress.ip_network(net["cidr"]):
                signals.append(f"ip:{src_ip} in {net['cidr']}")
        except ValueError:
            pass
    if ev.get("resolver_rcode") is not None:
        signals.append(
            f"dns:reply rcode={ev['resolver_rcode']} from the VPC resolver {net['resolver']}"
        )
    if signals:
        return ev, True, "; ".join(signals)
    return ev, False, (
        f"neither in-VPC signal fired: the source address toward {net['resolver']} was "
        f"{src_ip!r} (error {ev.get('src_ip_error')!r}), which is not inside the executor VPC "
        f"CIDR {net['cidr']}; and the VPC resolver at {net['resolver']} did not reply at all "
        f"(error {ev.get('resolver_error')!r})"
    )


# ---- the prober: one vantage point, chosen once and then fixed ------------------------------


class _Prober:
    """Runs RESP sessions from ONE vantage point, chosen once by `_pick_prober` and then fixed, so
    replies from different sockets are never compared. `label` names it in every assert message."""

    def __init__(self, label, fn):
        self.label = label
        self._fn = fn

    def sessions(self, specs: list[dict]) -> dict:
        return self._fn(specs)


def _pick_prober(ctx, lam, fn: str, host, port, *, in_vpc: bool, why: str, tls: bool,
                 subject: str, budget_s: float = 240, interval_s: float = 2) -> _Prober:
    """The vantage point that can actually reach `host:port`, or a hard failure explaining why not.

    Reachability is a bounded retry on a real `PING`. The outside path is tried first; elasticache
    is VPC-only, so on AWS it fails unless the check itself runs inside a VPC."""
    lam_fn = lambda specs: _invoke(  # noqa: E731 -- one-line adapter, named by the _Prober label
        ctx, lam, fn, {"op": "sessions", "sessions": specs}
    )
    runner_fn = lambda specs: _local_client()["_sessions"](specs)  # noqa: E731

    candidates = [("runner-outside-vpc", runner_fn)]
    if in_vpc:
        candidates.append(("lambda-in-vpc", lam_fn))

    attempts, deadline = [], time.monotonic() + budget_s
    while True:
        for label, caller in candidates:
            out = caller([{"host": host, "port": port, "tls": tls,
                           "commands": [["PING"]], "label": "reachability"}])
            res = (out.get("results") or [{}])[0]
            if res.get("ok") and base64.b64decode(res["replies"][0]) == b"+PONG\r\n":
                # tls_mode is asserted by the caller when it asked for TLS; recorded here so the
                # evidence travels with the prober.
                return _Prober(f"{label}(tls_mode={res.get('tls_mode')!r})", caller)
            attempts.append(f"{label}:{res.get('stage')}:{res.get('error') or res.get('replies')}")
        if time.monotonic() >= deadline:
            break
        time.sleep(interval_s)

    if _budget_spent(ctx):
        raise TimeoutError(f"a RESP PING to {subject} at {host}:{port}: the run budget ended "
                           f"first; not graded")
    detail = (
        f"{subject} advertises {host}:{port} (tls={tls}). No vantage point completed a RESP PING "
        f"within {budget_s}s. Attempts: {attempts[-8:]!r}."
    )
    if in_vpc:
        # The instrument is PROVEN to be in the VPC, so a failure to reach the endpoint is the
        # endpoint's. This is the verdict the check exists to produce, and it is the same on both
        # targets -- which is why there is no fork here.
        raise _dp_fail(
            f"the ElastiCache control plane provisioned a cache and advertised {host}:{port}, but "
            f"nothing there answers a RESP PING from inside its own VPC (executor proven in-VPC "
            f"by {why}). An endpoint that cannot be connected to is not a data plane. {detail}"
        )
    raise _no_executor(f"{why}. {detail}")


def _bring_up_executor(ctx, port: int) -> tuple:
    """Everything the data plane needs, in dependency order, before anything billable exists.

    Returns ``(net, subnet_group, prober_factory)``; the factory takes the cache endpoint and yields
    a fixed `_Prober`."""
    ec = ctx.client("elasticache")
    ec2 = ctx.client("ec2")
    lam = ctx.client("lambda")
    net = _create_infra_network(ctx, ec2, port)
    assert net["subnet_ids"], f"executor network {net['vpc_id']} has no subnet: {net!r}"

    role_arn = _vpc_exec_role_arn(ctx)
    fn, cfg_vpc = _deploy_executor(ctx, lam, net, role_arn)
    net["function_name"] = fn
    # Round-tripping VpcConfig is necessary but nowhere near sufficient -- echoing a field back is
    # the cheapest thing an emulator can do, which is why the real proof is the selftest below.
    assert sorted(cfg_vpc.get("SubnetIds") or []) == sorted(net["subnet_ids"]), (
        f"GetFunctionConfiguration reports VpcConfig.SubnetIds={cfg_vpc.get('SubnetIds')!r}, not "
        f"the {net['subnet_ids']!r} passed to CreateFunction"
    )

    evidence, in_vpc, why = _prove_executor_in_vpc(ctx, lam, fn, net)
    if not in_vpc:
        # A proven-executing function that is NOT in the VPC we named is a broken
        # instrument, and there is no point paying for a cache node we could never reach.
        raise _no_executor(
            f"CreateFunction accepted VpcConfig={cfg_vpc!r} and the package ran, but {why}. "
            f"Selftest evidence: {evidence!r}",
        )

    subnet_group = _ensure_cache_subnet_group(ctx, ec, net)

    def prober_for(host, portnum, *, tls: bool, subject: str) -> _Prober:
        return _pick_prober(ctx, lam, fn, host, portnum, in_vpc=in_vpc, why=why, tls=tls,
                            subject=subject, budget_s=round(_budget_s(ctx, 240)))

    return net, subnet_group, prober_for


# ---- RESP reply decoding, on the check side --------------------------------------------------


def _decoded(result: dict, *, expected: int, source: str, commands) -> list[bytes]:
    """The raw reply bytes of one session, asserted to be complete so callers can hard-subscript."""
    assert result.get("ok"), (
        f"[{source}] the RESP session did not complete: stage={result.get('stage')!r} "
        f"error={result.get('error')!r} host={result.get('host')!r}. Commands: {commands!r}"
    )
    raws = [base64.b64decode(r) for r in result.get("replies") or []]
    assert len(raws) == expected, (
        f"[{source}] the endpoint framed {len(raws)} of {expected} replies. The probe stops at the "
        f"first reply type RESP2 does not define, so a short list means the endpoint answered with "
        f"something that is not a RESP reply. Commands sent: {commands!r}. Raw replies: {raws!r}"
    )
    return raws


def _resp_error_name(raw: bytes) -> str | None:
    """The error NAME of a RESP2 error reply (`-READONLY You can't write...` -> `READONLY`), or
    None. The name is the contract; the message text after it varies by engine version."""
    if not raw.startswith(b"-"):
        return None
    return raw[1:-2].split(b" ", 1)[0].decode("utf-8", "replace")


def _resp_int(raw: bytes, *, source: str, cmd: str) -> int:
    """The integer in a RESP2 ``:<n>\\r\\n`` reply, as a FIDELITY assertion rather than a crash:
    the codec does not check the payload is numeric, and a bare ValueError reads as an environment
    error."""
    assert raw.startswith(b":") and raw.endswith(b"\r\n"), (
        f"[{source}] {cmd} must return a RESP integer reply (:<n>\\r\\n), got {raw!r}"
    )
    try:
        return int(raw[1:-2])
    except ValueError:
        raise AssertionError(
            f"[{source}] {cmd} framed an integer reply but its payload is not an integer: {raw!r}. "
            f"A client's int conversion would raise on this"
        ) from None


def _resp_array(raw: bytes, *, source: str, cmd: str) -> list[bytes | None]:
    """The elements of a flat RESP2 array reply, as bytes (None for a null bulk string)."""
    assert raw.startswith(b"*"), (
        f"[{source}] {cmd} must return a RESP array reply (*<n>\\r\\n...), got {raw[:200]!r}"
    )
    nl = raw.index(b"\r\n")
    count = int(raw[1:nl])
    out: list[bytes | None] = []
    pos = nl + 2
    for _ in range(max(0, count)):
        end = raw.index(b"\r\n", pos)
        head, pos = raw[pos:end], end + 2
        if head[:1] == b"$":
            ln = int(head[1:])
            if ln < 0:
                out.append(None)
                continue
            out.append(raw[pos:pos + ln])
            pos += ln + 2
        else:
            out.append(head[1:])
    assert len(out) == max(0, count), (
        f"[{source}] {cmd} declared an array of {count} elements and only {len(out)} could be "
        f"framed: {raw[:300]!r}"
    )
    return out


def _bulk(value: str | bytes) -> bytes:
    """The exact RESP2 bulk-string reply bytes for `value`, for a byte-equality assertion."""
    raw = value if isinstance(value, bytes) else value.encode()
    return b"$%d\r\n%s\r\n" % (len(raw), raw)


# ---- ElastiCache control-plane helpers ------------------------------------------------------


def _describe_rg(ec, rg_id: str):
    try:
        items = ec.describe_replication_groups(ReplicationGroupId=rg_id).get(
            "ReplicationGroups", []
        )
    except ClientError as exc:
        if "NotFound" in _code_of(exc):
            return None
        raise
    return items[0] if items else None


def _describe_cluster(ec, cluster_id: str, **extra):
    try:
        items = ec.describe_cache_clusters(CacheClusterId=cluster_id, **extra).get(
            "CacheClusters", []
        )
    except ClientError as exc:
        if "NotFound" in _code_of(exc):
            return None
        raise
    return items[0] if items else None


def _wait_rg_available(ec, rg_id: str, *, timeout_s: float):
    """Poll to `available`, raising on timeout. The terminal set deliberately EXCLUDES every
    transient state, so an assertion downstream can never span a transient and a terminal one."""
    rg = _poll(
        lambda: _describe_rg(ec, rg_id),
        lambda r: r is not None and r.get("Status") == "available",
        timeout_s=timeout_s,
        interval_s=2,
    )
    if rg is None:
        raise _never_ready(
            f"replication group {rg_id} did not reach Status='available' within {timeout_s}s; a "
            f"cache node genuinely takes minutes, so this bound is generous and a timeout means "
            f"the state machine never converged",
        )
    return rg


def _wait_cluster_available(ec, cluster_id: str, *, timeout_s: float, ctx=None):
    c = _poll(
        lambda: _describe_cluster(ec, cluster_id),
        lambda x: x is not None and x.get("CacheClusterStatus") == "available",
        timeout_s=timeout_s,
        interval_s=2,
    )
    if c is None:
        if ctx is not None and _budget_spent(ctx):
            raise TimeoutError(f"cache cluster {cluster_id} reaching 'available': the run budget "
                               f"ended first; not graded")
        raise _never_ready(
            f"cache cluster {cluster_id} did not reach CacheClusterStatus='available' within "
            f"{timeout_s}s",
        )
    return c


def _delete_rg_now(ec, rg_id: str, timeout_s: float = 900):
    """Get the billable nodes deleting; does not wait for the group to disappear."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            ec.delete_replication_group(ReplicationGroupId=rg_id, RetainPrimaryCluster=False)
            return
        except ClientError as exc:
            code = _code_of(exc)
            if code == "ReplicationGroupNotFound":
                return
            # A group still `creating` or `modifying` refuses deletion; retrying is the difference
            # between a teardown and a standing bill.
            if code != "InvalidReplicationGroupState" or time.monotonic() >= deadline:
                raise
            time.sleep(2)


def _delete_cluster_now(ec, cluster_id: str, timeout_s: float = 900):
    deadline = time.monotonic() + timeout_s
    while True:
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


# ---- this check's own helpers ----------------------------------------------------------------


def _redis_family(ec) -> tuple[str, str]:
    """``(engine_version, cache_parameter_group_family)`` from the TARGET's own catalogue.

    Slow Log needs Redis OSS 6.0+ (Valkey 7.x+), so the HIGHEST version the target offers is chosen
    rather than a pinned one."""
    versions = [
        v for v in _paginate(ec, "describe_cache_engine_versions", "CacheEngineVersions",
                             Engine="redis")
        if v.get("CacheParameterGroupFamily") and v.get("EngineVersion")
    ]
    assert versions, (
        "DescribeCacheEngineVersions(Engine='redis') returned no version carrying both an "
        "EngineVersion and a CacheParameterGroupFamily"
    )

    def _key(v):
        return [int(s) if s.isdigit() else 0 for s in str(v["EngineVersion"]).split(".")]

    best = sorted(versions, key=_key)[-1]
    return best["EngineVersion"], best["CacheParameterGroupFamily"]


def _param(ec, group: str, name: str) -> dict:
    """One parameter's record from `group`. Fails loudly if the family does not publish it."""
    for p in _paginate(ec, "describe_cache_parameters", "Parameters",
                       CacheParameterGroupName=group):
        if p.get("ParameterName") == name:
            return p
    raise AssertionError(
        f"parameter group {group} does not publish {name!r}. DescribeCacheParameters is the "
        f"target's own statement about which parameters exist, so a missing slow-log parameter "
        f"means this engine family has no slow log to govern"
    )


def _one(prober, host: str, port: int, commands: list[list[str]], *, label: str) -> list[bytes]:
    """Run `commands` on ONE fresh connection and return the raw reply bytes."""
    out = prober.sessions([{"host": host, "port": port, "tls": False,
                            "commands": commands, "label": label}])
    results = out.get("results") or []
    assert len(results) == 1, (
        f"[{prober.label}/{label}] the probe was given 1 session and returned {len(results)}: "
        f"{out!r}"
    )
    return _decoded(results[0], expected=len(commands), source=f"{prober.label}/{label}",
                    commands=commands)


def _await_slowlog(prober, host, port, key_prefix: str, want, *, label: str, why: str,
                   timeout_s: float = _PROPAGATION_BUDGET_S, ctx=None):
    """``(count, seconds)`` of the first slow-log round whose ``SLOWLOG LEN`` satisfies ``want``.

    ElastiCache does not expose ``CONFIG``, so the engine's pickup of an ``immediate`` parameter is
    observed through the slow log itself. RAISES on expiry, naming every count seen."""
    started = time.monotonic()
    deadline = started + timeout_s
    seen = []
    n = 0
    while True:
        n += 1
        count = _slowlog_round(prober, host, port, f"{key_prefix}{n}", label=label)
        seen.append(count)
        if want(count):
            return count, time.monotonic() - started
        if time.monotonic() >= deadline:
            break
        time.sleep(2)
    if ctx is not None and _budget_spent(ctx):
        raise TimeoutError(f"[{prober.label}/{label}] the slow-log threshold reaching the engine: "
                           f"the run budget ended first; not graded")
    raise AssertionError(
        f"[{prober.label}/{label}] within {timeout_s:.0f}s no slow-log round met the "
        f"expectation; SLOWLOG LEN after each RESET+SET read {seen!r}. {why}"
    )


def _set_threshold(ec, group: str, value: str, timeout_s: float = 600, interval_s: float = 2):
    """Modify the threshold, retrying while the group answers InvalidCacheParameterGroupState
    because a previous change is still reaching the node."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            ec.modify_cache_parameter_group(
                CacheParameterGroupName=group,
                ParameterNameValues=[{"ParameterName": _SLOWLOG_THRESHOLD,
                                      "ParameterValue": value}],
            )
            break
        except ClientError as exc:
            if _code_of(exc) != "InvalidCacheParameterGroupState" or time.monotonic() >= deadline:
                raise
        time.sleep(interval_s)
    stored = _param(ec, group, _SLOWLOG_THRESHOLD).get("ParameterValue")
    assert stored == value, (
        f"after ModifyCacheParameterGroup set {_SLOWLOG_THRESHOLD}={value!r}, "
        f"DescribeCacheParameters reports {stored!r}. A value the control plane silently clamped or "
        f"ignored is not the value the engine assertions below are about"
    )


def _slowlog_round(prober, host, port, key: str, *, label: str) -> int:
    """Reset the slow log, issue one SET, and return what `SLOWLOG LEN` reports.

    All three on ONE connection in one batch, so nothing touches the log between reset and count.
    `SLOWLOG GET` is not used: its nested-array reply is not framed by the probe's codec."""
    raws = _one(prober, host, port,
                [["SLOWLOG", "RESET"], ["SET", key, "slowlog-probe"], ["SLOWLOG", "LEN"]],
                label=label)
    assert raws[0] == b"+OK\r\n", (
        f"[{prober.label}/{label}] SLOWLOG RESET must answer +OK, got {raws[0]!r}. Without a "
        f"working reset the count below would include entries from earlier in this run and the "
        f"twin comparison would be meaningless"
    )
    assert raws[1] == b"+OK\r\n", (
        f"[{prober.label}/{label}] the SET whose logging is being measured must itself succeed with "
        f"+OK, got {raws[1]!r}"
    )
    return _resp_int(raws[2], source=f"{prober.label}/{label}", cmd="SLOWLOG LEN")


def _delete_param_group_when_free(ec, name: str, timeout_s: float = 900, interval_s: float = 2):
    """Delete the custom group once the cluster has released it."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            ec.delete_cache_parameter_group(CacheParameterGroupName=name)
            return
        except ClientError as exc:
            code = _code_of(exc)
            if code == "CacheParameterGroupNotFound":
                return
            if code != "InvalidCacheParameterGroupState":
                raise
            if time.monotonic() >= deadline:
                raise RuntimeError(f"cache parameter group {name} was not deleted: {exc!r}") from exc
        time.sleep(interval_s)


# sweep:never — provisions a billable ElastiCache cache node; 15-20 min of wall clock and real spend
# per run.
@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "concern:representation",
      "dp:native", "plane:data", "sweep:never")
def run(ctx) -> None:
    """`slowlog-log-slower-than` governs what the running engine records: at threshold 0 a SET is
    logged (count >= 1), at 10 s the identical SET is not (count exactly 0), and lowering the
    threshold again brings the recording back.

    Reference: https://repost.aws/knowledge-center/elasticache-turn-on-slow-log
    """
    ec = ctx.client("elasticache")
    account = ctx.client("sts").get_caller_identity()["Account"]

    net, subnet_group, prober_for = _bring_up_executor(ctx, _REDIS_PORT)

    group = ctx.unique_name("sim2real-behav-pg-slow-")
    cluster_id = ctx.unique_name("sim2real-behav-ecc-slow-")
    try:
        # ---- 1. a custom parameter group in the target's OWN family, threshold wide open ------
        engine_version, family = _redis_family(ec)
        ec.create_cache_parameter_group(
            CacheParameterGroupName=group,
            CacheParameterGroupFamily=family,
            Description="sim2real slow-log threshold governs engine recording",
            Tags=_MANAGED_TAGS,
        )
        ctx.on_cleanup(lambda: _delete_param_group_when_free(ec, group))

        threshold_param = _param(ec, group, _SLOWLOG_THRESHOLD)
        assert threshold_param.get("IsModifiable"), (
            f"{_SLOWLOG_THRESHOLD} reports IsModifiable={threshold_param.get('IsModifiable')!r} in "
            f"family {family!r}; this check exists to change it, so an unmodifiable parameter makes the "
            f"whole comparison impossible. Record: {threshold_param!r}"
        )
        assert threshold_param.get("ChangeType") == "immediate", (
            f"{_SLOWLOG_THRESHOLD} reports ChangeType={threshold_param.get('ChangeType')!r}, not "
            f"'immediate'. This check changes the threshold twice WITHOUT rebooting, so if real AWS "
            f"reports 'requires-reboot' the correct repair is to add a RebootCacheCluster leg after "
            f"each modify -- never to relax the engine assertions to accept either value. Record: "
            f"{threshold_param!r}"
        )
        _set_threshold(ec, group, _THRESHOLD_LOG_ALL)
        # A bounded log so the arms cannot spill into each other, and so the engine never grows an
        # unbounded structure while every command is being recorded.
        ec.modify_cache_parameter_group(
            CacheParameterGroupName=group,
            ParameterNameValues=[{"ParameterName": _SLOWLOG_MAX_LEN, "ParameterValue": "128"}],
        )

        # ---- 2. the subject (billable) --------------------------------------------------------
        try:
            created = ec.create_cache_cluster(
                CacheClusterId=cluster_id,
                Engine="redis",
                EngineVersion=engine_version,
                CacheNodeType=_NODE_TYPE,
                NumCacheNodes=1,
                Port=_REDIS_PORT,
                CacheParameterGroupName=group,
                CacheSubnetGroupName=subnet_group,
                SecurityGroupIds=[net["sg_id"]],
                TransitEncryptionEnabled=False,
                Tags=_MANAGED_TAGS,
            )["CacheCluster"]
        except ClientError as exc:
            if _code_of(exc) != "InsufficientCacheClusterCapacity":
                raise
            raise _no_capacity(
                f"no {_NODE_TYPE} capacity for subnet group {subnet_group} in account {account}: "
                f"{_msg_of(exc)}",
            ) from exc
        ctx.on_cleanup(lambda: _delete_cluster_now(ec, cluster_id))
        assert created["CacheClusterId"] == cluster_id, created
        assert created["CacheClusterStatus"] == "creating", (
            f"CreateCacheCluster must report CacheClusterStatus='creating', got "
            f"{created['CacheClusterStatus']!r}"
        )

        _wait_cluster_available(ec, cluster_id,
                                timeout_s=_budget_s(ctx, _CLUSTER_AVAILABLE_BUDGET_S), ctx=ctx)
        node = _describe_cluster(ec, cluster_id, ShowCacheNodeInfo=True) or {}
        nodes = node.get("CacheNodes") or []
        assert len(nodes) == 1, (
            f"asked for one cache node; DescribeCacheClusters reports {nodes!r} for {cluster_id}"
        )
        ep = nodes[0].get("Endpoint") or {}
        host, port = ep.get("Address"), ep.get("Port")
        if not host or not port:
            raise _dp_fail(
                f"cluster {cluster_id} is 'available' but advertises no connectable endpoint "
                f"(Address={host!r} Port={port!r})"
            )
        port = int(port)
        host, port = ctx.endpoint_host(host, port)
        prober = prober_for(host, port, tls=False, subject=f"cache cluster {cluster_id}")

        # ---- 4. arm A: threshold 0, the command IS recorded ----------------------------------
        # The engine default is 10000 microseconds, under which a SET on a near-empty cache is never
        # logged, so a count here is also the proof that the group's threshold reached the engine.
        logged = _slowlog_round(prober, host, port, ctx.unique_name("sim2real:slow:a:"),
                                label="arm-log-all")
        assert logged >= 1, (
            f"[{prober.label}] with {_SLOWLOG_THRESHOLD}={_THRESHOLD_LOG_ALL!r} the engine must record "
            f"the SET in its slow log, so SLOWLOG LEN must be at least 1 immediately after a SLOWLOG "
            f"RESET; it reports {logged}. A lower bound rather than an exact count is deliberate: at a "
            f"zero threshold the engine may also log the RESET and the LEN themselves, which varies by "
            f"engine version. Zero, however, means nothing is being recorded at all"
        )

        # ---- 5. arm B: threshold 10s, the IDENTICAL command is NOT recorded -------------------
        # Same cluster, same command shape, same probe, same connection discipline -- only the
        # threshold differs, so this is a structural contrast and not a timed window.
        _set_threshold(ec, group, _THRESHOLD_LOG_NONE)
        suppressed, raised_s = _await_slowlog(
            prober, host, port, ctx.unique_name("sim2real:slow:b:"), lambda c: c == 0,
            label="arm-log-none", timeout_s=_budget_s(ctx, _PROPAGATION_BUDGET_S), ctx=ctx,
            why=(
                f"{_SLOWLOG_THRESHOLD} reports ChangeType='immediate', so the target itself promised "
                f"the 10-second threshold takes effect without a reboot; until it does every SET is "
                f"still logged, so this bounded wait is the gate on the arm rather than a sleep"
            ),
        )
        assert suppressed == 0, (
            f"[{prober.label}] with {_SLOWLOG_THRESHOLD}={_THRESHOLD_LOG_NONE!r} (10 seconds) the "
            f"engine must record NOTHING, so SLOWLOG LEN must be exactly 0 after a SLOWLOG RESET; it "
            f"reports {suppressed}. No command this check issues against a cache holding a handful of "
            f"keys takes ten seconds, so any entry means the threshold is stored and not consulted. The "
            f"identical command logged {logged} entries at threshold {_THRESHOLD_LOG_ALL!r} "
            f"{raised_s:.1f}s earlier on this same cluster"
        )

        # ---- 6. restore, and the terminal read ------------------------------------------------
        # Repair only the withheld thing and DEMAND the recording back. A target that faked the
        # suppression by having no slow log at all reaches here and fails, which is exactly what the
        # restore leg exists to catch.
        _set_threshold(ec, group, _THRESHOLD_LOG_ALL)
        restored, lowered_s = _await_slowlog(
            prober, host, port, ctx.unique_name("sim2real:slow:c:"), lambda c: c >= 1,
            label="arm-restored", timeout_s=_budget_s(ctx, _PROPAGATION_BUDGET_S), ctx=ctx,
            why=(
                f"the threshold was lowered back to {_THRESHOLD_LOG_ALL!r}; a target that suppressed by "
                f"having no slow log at all never records the SET again"
            ),
        )
        assert restored >= 1, (
            f"[{prober.label}] after lowering {_SLOWLOG_THRESHOLD} back to "
            f"{_THRESHOLD_LOG_ALL!r} the engine must record the SET again, so SLOWLOG LEN must be at "
            f"least 1; it reports {restored}. Sequence measured this run: {logged} entries at "
            f"threshold 0, then exactly {suppressed} at threshold {_THRESHOLD_LOG_NONE!r} (engine "
            f"picked it up in {raised_s:.1f}s), then {restored} after lowering it again (picked up in "
            f"{lowered_s:.1f}s). A target that suppressed by having no slow log at all fails precisely "
            f"here"
        )
    finally:
        # Teardown under this check's own budget, in dependency order, on every path: the function
        # first so its interface drains while the node is deleted, then the node waited out, the
        # parameter group, the cache subnet group and the VPC once it holds no interface.
        _delete_function(ctx, ctx.client("lambda"), net["function_name"])
        _delete_cluster_now(ec, cluster_id)
        _wait_cluster_gone(ec, cluster_id)
        _delete_param_group_when_free(ec, group)
        _delete_cache_subnet_group(ec, subnet_group)
        _teardown_network(ctx.client("ec2"), net["vpc_id"], timeout_s=_NET_DRAIN_S)



if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
