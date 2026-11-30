"""slow-log-delivery-lands-the-engine-command-in-cloudwatch-logs."""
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

CHECK = "slow-log-delivery-lands-the-engine-command-in-cloudwatch-logs"
GROUP = "e2e"
SERVICES = ["elasticache", "logs"]

# ElastiCache redacts key names and values in delivered slow-log records ("GET ... (1 more
# arguments)"), so records are correlated by command verb, CacheClusterId and a ClientAddress
# inside the executor VPC's randomized CIDR. Entries are pulled from the engine periodically, so
# delivery takes minutes; ApplyImmediately is required for every log-delivery modification.
# https://docs.aws.amazon.com/AmazonElastiCache/latest/dg/Log_Delivery.html

_REDIS_PORT = 6379
_NODE_TYPE = "cache.t3.micro"

_SLOWLOG_THRESHOLD = "slowlog-log-slower-than"
_SLOWLOG_MAX_LEN = "slowlog-max-len"

# One read-only marker verb per arm, each issued exactly once in this check: the verb is the only
# command-level correlation a redacted record permits.
_VERB_BEFORE = "GETRANGE"   # must be delivered
_VERB_WITHHELD = "STRLEN"   # must NOT be delivered while delivery is disabled
_VERB_AFTER = "TYPE"        # must be delivered again once delivery is restored

_CLUSTER_AVAILABLE_BUDGET_S = 1200
_PROPAGATION_BUDGET_S = 180
_DELIVERY_BUDGET_S = 900
_CONFIG_SETTLE_BUDGET_S = 600
# 3x the measured delivery latency, floored so a fast positive cannot shrink it to nothing and
# capped so the check stays inside its budget.
_ABSENCE_FLOOR_S = 240
_ABSENCE_CEILING_S = 900


# The RESP2 codec, DNS prober and route lookup live in _HANDLER_SRC, the Lambda package source.
# The runner-side probe compiles the same string (see _local_client), so both vantage points run
# byte-identical client code and any disagreement is about the network.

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
    """Compile _HANDLER_SRC in this process and return its namespace.

    Runner and Lambda then drive the same codec, so the two vantage points cannot differ by client.
    """
    if not _LOCAL_NS:
        exec(compile(_HANDLER_SRC, "<invpc-handler>", "exec"), _LOCAL_NS)  # noqa: S102
    return _LOCAL_NS



# Marks a data-plane FAIL, so a failure message quoting `Connection refused` or `Read timed out`
# is graded as a fidelity failure rather than an environment error.
DATAPLANE_MARKER = "DATAPLANE_UNIMPLEMENTED"

def _dp_fail(msg: str) -> AssertionError:
    """The data-plane FAIL, returned rather than raised so a call site keeps `from exc` chaining."""
    return AssertionError(f"{DATAPLANE_MARKER}: {msg}")


def _no_executor(msg: str):
    """The in-VPC executor is unusable, so this run measured nothing."""
    return AssertionError(f"the in-VPC executor is unusable, so this run measured nothing: {msg}")


def _no_capacity(msg: str):
    """InsufficientCacheClusterCapacity: no node of the requested type could be placed."""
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


def _error_code(call) -> str:
    """The error code `call` raises; raises AssertionError on unexpected success."""
    try:
        result = call()
    except ClientError as exc:
        return _code_of(exc)
    raise AssertionError(
        f"the call was expected to be REFUSED and instead succeeded, returning {result!r}"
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


# The check creates its own VPC, subnets, self-referencing security group and cache subnet group.
# A deleted VpcConfig Lambda leaves a Hyperplane ENI behind for a while, so the network deletes
# wait (bounded) for those ENIs to leave.

_MANAGED_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
]

# Carries the EC2 ENI actions without which CreateFunction with VpcConfig is rejected synchronously.
_VPC_ACCESS_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaVPCAccessExecutionRole"

_POLL_S = 2
_TEARDOWN_S = 1200


def _has_self_ingress(ec2, sg_id: str, port: int) -> bool:
    """Does sg_id already admit `port` from itself?

    Matched on the group pair, not a CIDR, so a connect proves the traffic came from our ENI.
    """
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
    """Authorize the self-referencing rule on `port`, then read it back.

    The DNS-based in-VPC proof does not touch the cache port, so the rule is verified separately.
    """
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
        if _code_of(exc) != "InvalidPermission.Duplicate":
            raise
    assert _has_self_ingress(ec2, sg_id, port), (
        f"{sg_id} still does not admit tcp/{port} from itself after authorizing; the round trip "
        f"below could not have distinguished this from a broken cache data plane"
    )


def _ensure_dns_attributes(ec2, vpc_id: str) -> None:
    """Turn on both DNS attributes; the VPC resolver proof needs DNS support."""
    for attr in ("EnableDnsSupport", "EnableDnsHostnames"):
        ec2.modify_vpc_attribute(VpcId=vpc_id, **{attr: {"Value": True}})


def _usable_azs(ec2, want: int = 2) -> list[str]:
    """`want` availability zones this account can place a subnet in, never a hardcoded zone name.

    ElastiCache publishes no per-AZ node-type catalogue, so two zones let it place the node.
    """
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


def _create_network(ctx, ec2, port: int) -> dict:
    """A fresh VPC with one subnet per usable zone (up to two) and one self-referencing group.

    A random second octet makes the "source address inside our VPC" assertion sharp.
    """
    cidr = f"10.{random.randrange(20, 250)}.0.0/16"
    vpc_id = ec2.create_vpc(
        CidrBlock=cidr,
        TagSpecifications=[{"ResourceType": "vpc", "Tags": _MANAGED_TAGS}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _delete_net(ec2, "delete_vpc", VpcId=vpc_id))
    _ensure_dns_attributes(ec2, vpc_id)
    subnet_ids = []
    for octet, az in enumerate(_usable_azs(ec2), start=1):
        subnet_id = ec2.create_subnet(
            VpcId=vpc_id,
            CidrBlock=f"10.{cidr.split('.')[1]}.{octet}.0/24",
            AvailabilityZone=az,
            TagSpecifications=[{"ResourceType": "subnet", "Tags": _MANAGED_TAGS}],
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(lambda sid=subnet_id: _delete_net(ec2, "delete_subnet", SubnetId=sid))
        subnet_ids.append(subnet_id)
    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-invpc-sg-"),
        Description="sim2real in-VPC executor: Lambda ENI + ElastiCache node, self-referencing",
        VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _MANAGED_TAGS}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _delete_net(ec2, "delete_security_group", GroupId=sg_id))
    _ensure_self_ingress(ec2, sg_id, port)
    return {
        "vpc_id": vpc_id,
        "cidr": cidr,
        "resolver": str(ipaddress.ip_network(cidr).network_address + 2),
        "subnet_ids": sorted(subnet_ids),
        "sg_id": sg_id,
    }


def _create_cache_subnet_group(ctx, ec, net: dict) -> str:
    name = ctx.unique_name("sim2real-behav-invpc-sng-")
    ec.create_cache_subnet_group(
        CacheSubnetGroupName=name,
        CacheSubnetGroupDescription="sim2real in-VPC executor network",
        SubnetIds=net["subnet_ids"],
        Tags=_MANAGED_TAGS,
    )
    ctx.on_cleanup(lambda: _delete_cache_subnet_group(ec, name))
    return name


def _delete_cache_subnet_group(ec, name: str) -> None:
    try:
        ec.delete_cache_subnet_group(CacheSubnetGroupName=name)
    except ClientError as exc:
        if _code_of(exc) != "CacheSubnetGroupNotFound":
            raise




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
    """An execution role that can create ENIs, created per run and deleted on teardown.

    AWSLambdaVPCAccessExecutionRole carries the EC2 actions without which CreateFunction with
    VpcConfig is rejected outright.
    """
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
    """The whole deployment package: one stdlib file, no dependency, no layer."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(filename, src)
    return buf.getvalue()


def _deploy_executor(ctx, lam, net: dict, role_arn: str) -> tuple[str, dict]:
    """CreateFunction with VpcConfig, retried through IAM propagation, then wait Active.

    A role created seconds ago is rejected with InvalidParameterValueException until it propagates.
    """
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
    deadline = time.monotonic() + _budget_s(ctx, 120.0)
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
                if transient and _budget_spent(ctx):
                    raise TimeoutError("CreateFunction waiting for the execution role to be "
                                       "assumable: the run budget ended first; not graded") from exc
                raise _no_executor(
                    f"CreateFunction with VpcConfig={kwargs['VpcConfig']!r} was rejected: "
                    f"{_code_of(exc)}: {msg}"
                ) from exc
            time.sleep(2)
    ctx.on_cleanup(lambda: _delete_function(ctx, lam, name))

    last = _poll(
        lambda: lam.get_function_configuration(FunctionName=name),
        lambda c: c.get("State") in ("Active", "Failed"),
        timeout_s=_budget_s(ctx, 300.0),
        interval_s=1,
    )
    if last is None:
        if _budget_spent(ctx):
            raise TimeoutError(f"the in-VPC executor {name} reaching State=Active: the run budget "
                               f"ended first; not graded")
        raise AssertionError(
            f"the in-VPC executor {name} did not reach State=Active within the bounded wait (a "
            f"first Hyperplane ENI in a fresh subnet/security-group pair is the slow part)"
        )
    if last["State"] != "Active":
        raise _no_executor(
            f"{name} entered State={last['State']!r}: {last.get('StateReason')!r}"
        )
    return name, (last.get("VpcConfig") or {})


def _delete_function(ctx, lam, name: str):
    """Delete the function and its log group; Lambda releases the Hyperplane ENI asynchronously."""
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
    """One synchronous Invoke, returning the decoded handler result.

    The handler never raises, so a FunctionError or non-200 means the executor itself is unusable.
    """
    resp = lam.invoke(
        FunctionName=fn, InvocationType="RequestResponse", Payload=json.dumps(payload).encode()
    )
    raw = resp["Payload"].read()
    if resp.get("FunctionError") or resp.get("StatusCode") != 200:
        raise _no_executor(
            f"Invoke of {fn} returned StatusCode={resp.get('StatusCode')!r} "
            f"FunctionError={resp.get('FunctionError')!r}: {raw[:600]!r}"
        )
    try:
        out = json.loads(raw)
    except ValueError as exc:
        raise _no_executor(
            f"Invoke of {fn} returned a body that is not JSON: {raw[:600]!r}"
        ) from exc
    if not isinstance(out, dict):
        raise _no_executor(
            f"Invoke of {fn} returned {type(out).__name__}, not the handler's object: {out!r}"
        )
    return out




def _prove_executor_in_vpc(ctx, lam, fn: str, net: dict) -> tuple[dict, bool, str]:
    """Before anything billable exists, decide whether the executor runs inside the VPC.

    Returns (evidence, in_vpc, reason): a nonce digest proves our code ran, and a source IP in the
    VPC CIDR or any reply from the VPC resolver at CIDR-base+2 proves it ran inside the VPC.
    """
    nonce = secrets.token_hex(16)
    ev = _invoke(ctx, lam, fn, {
        "op": "selftest", "nonce": nonce, "resolver": net["resolver"],
        "probe_host": net["resolver"], "probe_port": 53, "dns_name": "amazonaws.com",
    })

    # Our code executed.
    expected = hashlib.sha256(
        f"{nonce}|{ev.get('src_ip')}|{ev.get('resolver_rcode')}".encode()
    ).hexdigest()
    if ev.get("nonce") != nonce or ev.get("proof") != expected:
        raise _no_executor(
            f"the invoke returned {ev!r}, which does not carry sha256 over the nonce {nonce!r} "
            f"bound to the network fields it reported (expected proof {expected!r}); the target "
            f"accepted CreateFunction and Invoke but did not execute the package"
        )

    # It executed inside the VPC we asked for.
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




class _Prober:
    """Runs RESP sessions from one vantage point, fixed for the check; `label` names which."""

    def __init__(self, label, fn):
        self.label = label
        self._fn = fn

    def sessions(self, specs: list[dict]) -> dict:
        return self._fn(specs)


def _pick_prober(ctx, lam, fn: str, host, port, *, in_vpc: bool, why: str, tls: bool,
                 subject: str, budget_s: float = 240, interval_s: float = 2) -> _Prober:
    """The vantage point that can reach `host:port`, or a hard failure explaining why not.

    A newly available node may refuse the first connect, so reachability is a bounded PING retry.
    """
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
                # Recorded so the evidence travels with the prober.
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
        # The executor is proven in the VPC, so an unreachable endpoint is the endpoint's failure.
        raise _dp_fail(
            f"the ElastiCache control plane provisioned a cache and advertised {host}:{port}, but "
            f"nothing there answers a RESP PING from inside its own VPC (executor proven in-VPC "
            f"by {why}). An endpoint that cannot be connected to is not a data plane. {detail}"
        )
    raise _no_executor(f"{why}. {detail}")


def _bring_up_executor(ctx, port: int) -> tuple:
    """Everything the data plane needs, proven before any billable cache node exists.

    Returns ``(net, subnet_group, prober_factory, release_executor)``.
    """
    ec = ctx.client("elasticache")
    ec2 = ctx.client("ec2")
    lam = ctx.client("lambda")

    # Role first so its teardown runs last: Lambda deletes the Hyperplane ENIs with its permissions.
    role_arn = _vpc_exec_role_arn(ctx)

    net = _create_network(ctx, ec2, port)
    assert net["subnet_ids"], f"executor network {net['vpc_id']} has no subnet: {net!r}"

    fn, cfg_vpc = _deploy_executor(ctx, lam, net, role_arn)
    # Echoing VpcConfig back proves little; the selftest below is the real proof.
    assert sorted(cfg_vpc.get("SubnetIds") or []) == sorted(net["subnet_ids"]), (
        f"GetFunctionConfiguration reports VpcConfig.SubnetIds={cfg_vpc.get('SubnetIds')!r}, not "
        f"the {net['subnet_ids']!r} passed to CreateFunction"
    )

    evidence, in_vpc, why = _prove_executor_in_vpc(ctx, lam, fn, net)
    if not in_vpc:
        # A function proven to execute outside the named VPC could never reach the cache.
        raise _no_executor(
            f"CreateFunction accepted VpcConfig={cfg_vpc!r} and the package ran, but {why}. "
            f"Selftest evidence: {evidence!r}"
        )

    subnet_group = _create_cache_subnet_group(ctx, ec, net)

    def prober_for(host, portnum, *, tls: bool, subject: str) -> _Prober:
        return _pick_prober(ctx, lam, fn, host, portnum, in_vpc=in_vpc, why=why, tls=tls,
                            subject=subject, budget_s=_budget_s(ctx, 240.0))

    return net, subnet_group, prober_for, lambda: _delete_function(ctx, lam, fn)




def _decoded(result: dict, *, expected: int, source: str, commands) -> list[bytes]:
    """The raw reply bytes of one session, asserted complete so callers can index safely."""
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
    """The error NAME of a RESP2 error reply (`-READONLY ...` -> `READONLY`), or None.

    The name is the contract; the message text after it varies by engine version.
    """
    if not raw.startswith(b"-"):
        return None
    return raw[1:-2].split(b" ", 1)[0].decode("utf-8", "replace")


def _resp_int(raw: bytes, *, source: str, cmd: str) -> int:
    """The integer in a RESP2 ``:<n>\\r\\n`` reply, asserted numeric rather than crashing."""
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


def _wait_cluster_available(ec, cluster_id: str, *, timeout_s: float, ctx=None):
    c = _poll(
        lambda: _describe_cluster(ec, cluster_id),
        lambda x: x is not None and x.get("CacheClusterStatus") == "available",
        timeout_s=timeout_s,
        interval_s=_POLL_S,
    )
    if c is None:
        if ctx is not None and _budget_spent(ctx):
            raise TimeoutError(f"cache cluster {cluster_id} reaching 'available': the run budget "
                               f"ended first; not graded")
        raise AssertionError(
            f"cache cluster {cluster_id} did not reach CacheClusterStatus='available' within "
            f"{timeout_s}s"
        )
    return c


def _delete_cluster_and_wait(ec, cluster_id: str, timeout_s: float = _TEARDOWN_S):
    """Delete the cluster and wait until it is gone, so its dependencies can be deleted next."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            ec.delete_cache_cluster(CacheClusterId=cluster_id)
            break
        except ClientError as exc:
            code = _code_of(exc)
            if code == "CacheClusterNotFound":
                return
            if code != "InvalidCacheClusterState" or time.monotonic() >= deadline:
                raise
            time.sleep(2)
    while _describe_cluster(ec, cluster_id) is not None:
        if time.monotonic() >= deadline:
            raise RuntimeError(
                f"cache cluster {cluster_id} still exists {timeout_s}s after DeleteCacheCluster"
            )
        time.sleep(_POLL_S)




def _redis_family(ec) -> tuple[str, str]:
    """``(engine_version, cache_parameter_group_family)`` from the TARGET's own catalogue."""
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


def _await_engine_recording(prober, host, port, *,
                            budget_s: float = _PROPAGATION_BUDGET_S, ctx=None) -> None:
    """Bounded retry until the engine records every command; raises on expiry.

    ElastiCache refuses `CONFIG`, so a fast `ECHO` showing up in `SLOWLOG LEN` is the proof.
    """
    last = None
    deadline = time.monotonic() + budget_s
    while True:
        replies = _one(prober, host, port, [["ECHO", "sim2real-slowlog-probe"], ["SLOWLOG", "LEN"]],
                       label="await-slowlog-recording")
        last = _resp_int(replies[1], source=prober.label, cmd="SLOWLOG LEN")
        if last >= 1:
            return
        if time.monotonic() >= deadline:
            break
        time.sleep(_POLL_S)
    if ctx is not None and _budget_spent(ctx):
        raise TimeoutError(f"[{prober.label}] the engine recording slow-log entries: the run "
                           f"budget ended first; not graded")
    raise AssertionError(
        f"[{prober.label}] the running engine recorded no slow-log entry for a sub-millisecond ECHO "
        f"within {budget_s:.0f}s (SLOWLOG LEN last answered {last!r}). The parameter group "
        f"setting {_SLOWLOG_THRESHOLD}=0 was accepted by the control plane, so nothing about "
        f"slow-log DELIVERY can be measured until the engine is actually recording entries"
    )


def _ensure_log_group(ctx, logs, name: str) -> None:
    """Create-or-adopt the destination log group, and register its teardown."""
    try:
        logs.create_log_group(logGroupName=name, tags={t["Key"]: t["Value"] for t in _MANAGED_TAGS})
    except ClientError as exc:
        if _code_of(exc) != "ResourceAlreadyExists":
            raise
    ctx.on_cleanup(lambda: _delete_log_group(logs, name))
    groups = _paginate(logs, "describe_log_groups", "logGroups", logGroupNamePrefix=name)
    assert any(g.get("logGroupName") == name for g in groups), (
        f"log group {name!r} does not exist after create-or-adopt; DescribeLogGroups on that prefix "
        f"returned {[g.get('logGroupName') for g in groups]!r}. Without the destination there is no "
        f"consumer for this join"
    )


def _delete_log_group(logs, name: str) -> None:
    try:
        logs.delete_log_group(logGroupName=name)
    except ClientError as exc:
        if _code_of(exc) != "ResourceNotFound":
            raise


def _delivered(logs, group: str, cluster_id: str, since_ms: int) -> list[dict]:
    """Every JSON slow-log record in `group` since `since_ms` that belongs to `cluster_id`.

    A non-JSON message is kept with a `_raw` marker, so a wrong format is reported, not dropped.
    """
    out: list[dict] = []
    for ev in _paginate(logs, "filter_log_events", "events", logGroupName=group,
                        startTime=since_ms):
        msg = ev.get("message") or ""
        try:
            rec = json.loads(msg)
        except ValueError:
            out.append({"_raw": msg, "_not_json": True})
            continue
        if not isinstance(rec, dict):
            out.append({"_raw": msg, "_not_json": True})
            continue
        if rec.get("CacheClusterId") == cluster_id:
            out.append(rec)
    return out


def _verb_of(rec: dict) -> str:
    """The command verb of a delivered record, upper-cased; `""` when the field is absent.

    The rest of the command is redacted by AWS, so only the first token is meaningful.
    """
    return str(rec.get("Command") or "").strip().split(" ", 1)[0].upper()


def _await_delivery(logs, group: str, cluster_id: str, verb: str, since_ms: int, *,
                    why: str, budget_s: float = _DELIVERY_BUDGET_S,
                    ctx=None) -> tuple[dict, float]:
    """(record, seconds) for the first delivered record whose verb is `verb`. RAISES on expiry."""
    started = time.monotonic()
    deadline = started + budget_s
    seen: list[str] = []
    while True:
        records = _delivered(logs, group, cluster_id, since_ms)
        for rec in records:
            if _verb_of(rec) == verb:
                return rec, time.monotonic() - started
        seen = sorted({_verb_of(r) or ("<not-json>" if r.get("_not_json") else "<no-Command>")
                       for r in records})
        if time.monotonic() >= deadline:
            break
        time.sleep(_POLL_S)
    if ctx is not None and _budget_spent(ctx):
        raise TimeoutError(f"delivery of a {verb!r} slow-log record to {group!r}: the run budget "
                           f"ended first; not graded")
    raise AssertionError(
        f"no slow-log record for command verb {verb!r} was delivered to CloudWatch Logs group "
        f"{group!r} for cluster {cluster_id!r} within {budget_s:.0f}s. Verbs actually "
        f"delivered for this cluster: {seen!r}. {why}"
    )


def _await_drained(logs, group: str, cluster_id: str, since_ms: int, *, quiet_s: float,
                   timeout_s: float | None = None, ctx=None) -> int:
    """Poll until no new record for `cluster_id` has landed for `quiet_s`; return the count.

    Raises if the stream is still growing after `timeout_s`, by default
    `quiet_s + _DELIVERY_BUDGET_S`.
    """
    started = time.monotonic()
    deadline = started + (quiet_s + _DELIVERY_BUDGET_S if timeout_s is None else timeout_s)
    count = len(_delivered(logs, group, cluster_id, since_ms))
    quiet_since = started
    while True:
        time.sleep(_POLL_S)
        now = len(_delivered(logs, group, cluster_id, since_ms))
        if now != count:
            count, quiet_since = now, time.monotonic()
        elif time.monotonic() - quiet_since >= quiet_s:
            return count
        if time.monotonic() >= deadline:
            if ctx is not None and _budget_spent(ctx):
                raise TimeoutError(f"the slow-log stream to {group!r} going quiet: the run budget "
                                   f"ended first; not graded")
            raise AssertionError(
                f"slow-log delivery to {group!r} was disabled and the record count for "
                f"{cluster_id!r} was still growing ({count}) after "
                f"{time.monotonic() - started:.0f}s; it never stayed unchanged for {quiet_s:.0f}s"
            )


def _slowlog_config(ec, cluster_id: str) -> dict | None:
    """The cluster's slow-log LogDeliveryConfiguration, or None if it has none."""
    cluster = _describe_cluster(ec, cluster_id)
    assert cluster is not None, (
        f"DescribeCacheClusters no longer returns {cluster_id}, which this check created"
    )
    for cfg in cluster.get("LogDeliveryConfigurations") or []:
        if cfg.get("LogType") == "slow-log":
            return cfg
    return None


def _await_slowlog_config(ec, cluster_id: str, *, want_active: bool,
                          budget_s: float = _CONFIG_SETTLE_BUDGET_S, ctx=None) -> dict | None:
    """Poll until the slow-log delivery config is (not) `active`; raises on expiry.

    Transient `enabling`, `modifying` and `disabling` states never satisfy the predicate.
    """
    def settled(cfg):
        if want_active:
            return cfg is not None and cfg.get("Status") == "active"
        return cfg is None or cfg.get("Status") not in ("active", "enabling", "modifying",
                                                        "disabling")

    last = _poll(lambda: _slowlog_config(ec, cluster_id), settled,
                 timeout_s=budget_s, interval_s=_POLL_S)
    if last is None and want_active:
        if ctx is not None and _budget_spent(ctx):
            raise TimeoutError(f"cluster {cluster_id} reporting an ACTIVE slow-log delivery "
                               f"config: the run budget ended first; not graded")
        raise AssertionError(
            f"cluster {cluster_id} never reported an ACTIVE slow-log LogDeliveryConfiguration "
            f"within {budget_s:.0f}s; last seen {_slowlog_config(ec, cluster_id)!r}"
        )
    return last


def _delete_param_group_when_free(ec, name: str, timeout_s: float = 900, interval_s: float = 2):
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


def _slowlog_delivery(group: str, *, enabled: bool) -> dict:
    """The LogDeliveryConfigurationRequest for slow-log -> CloudWatch Logs, enabled or not.

    A disable names only the log type: ModifyCacheCluster refuses a disable that also carries the
    destination ("Failed to disable the log delivery. Specify only the log type.").
    """
    if not enabled:
        return {"LogType": "slow-log", "Enabled": False}
    return {
        "LogType": "slow-log",
        "DestinationType": "cloudwatch-logs",
        "DestinationDetails": {"CloudWatchLogsDetails": {"LogGroup": group}},
        "LogFormat": "json",
        "Enabled": enabled,
    }


# sweep:never — provisions a billable ElastiCache cache node plus vended-log delivery (CloudWatch
# Logs charges apply); 30-45 min of wall clock and real spend per run.
@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "concern:metrics", "dp:native",
      "plane:data", "sweep:never")
def run(ctx) -> None:
    """A RESP command run against the cache is delivered as a JSON slow-log record to the
    configured CloudWatch Logs group; while delivery is disabled nothing new arrives for 3x the
    measured latency, and re-enabling it delivers a later command again.

    Reference: https://docs.aws.amazon.com/AmazonElastiCache/latest/dg/Log_Delivery.html
    """
    try:
        _body(ctx)
    except BaseException:
        # The body's failure is the verdict; a teardown failure behind it is reported, not swapped in.
        try:
            ctx.run_cleanups()
        except Exception as exc:  # noqa: BLE001 -- printed so a leak is still visible
            print(f"teardown after a failed check body: {exc}")
        raise
    ctx.run_cleanups()


def _body(ctx) -> None:
    ec = ctx.client("elasticache")
    logs = ctx.client("logs")
    account = ctx.client("sts").get_caller_identity()["Account"]

    net, subnet_group, prober_for, release_executor = _bring_up_executor(ctx, _REDIS_PORT)

    log_group = f"/aws/elasticache/{ctx.unique_name('sim2real-behav-slowlog-')}"
    _ensure_log_group(ctx, logs, log_group)

    # A parameter group that makes the engine record everything; slowlog-max-len is raised because
    # entries beyond it "might not be delivered".
    engine_version, family = _redis_family(ec)
    pg = ctx.unique_name("sim2real-behav-pg-dlv-")
    ec.create_cache_parameter_group(
        CacheParameterGroupName=pg,
        CacheParameterGroupFamily=family,
        Description="sim2real slow-log delivery join",
        Tags=_MANAGED_TAGS,
    )
    ctx.on_cleanup(lambda: _delete_param_group_when_free(ec, pg))
    ec.modify_cache_parameter_group(
        CacheParameterGroupName=pg,
        ParameterNameValues=[
            {"ParameterName": _SLOWLOG_THRESHOLD, "ParameterValue": "0"},
            {"ParameterName": _SLOWLOG_MAX_LEN, "ParameterValue": "1000"},
        ],
    )

    cluster_id = ctx.unique_name("sim2real-behav-ecc-dlv-")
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
            LogDeliveryConfigurations=[_slowlog_delivery(log_group, enabled=True)],
            Tags=_MANAGED_TAGS,
        )["CacheCluster"]
    except ClientError as exc:
        if _code_of(exc) != "InsufficientCacheClusterCapacity":
            raise
        raise _no_capacity(
            f"no {_NODE_TYPE} capacity for subnet group {subnet_group} in account {account}: "
            f"{_msg_of(exc)}"
        ) from exc
    ctx.on_cleanup(lambda: _delete_cluster_and_wait(ec, cluster_id))
    assert created["CacheClusterId"] == cluster_id, (
        f"CreateCacheCluster must echo the requested id {cluster_id!r}, got "
        f"{created.get('CacheClusterId')!r}"
    )
    assert created["CacheClusterStatus"] == "creating", (
        f"CreateCacheCluster must report CacheClusterStatus='creating', got "
        f"{created['CacheClusterStatus']!r}"
    )

    _wait_cluster_available(ec, cluster_id,
                            timeout_s=_budget_s(ctx, _CLUSTER_AVAILABLE_BUDGET_S), ctx=ctx)
    cfg = _await_slowlog_config(ec, cluster_id, want_active=True,
                                budget_s=_budget_s(ctx, _CONFIG_SETTLE_BUDGET_S), ctx=ctx)
    assert cfg is not None, (
        f"cluster {cluster_id} reached 'available' with no slow-log LogDeliveryConfiguration at all, "
        f"though one was passed to CreateCacheCluster"
    )
    details = ((cfg.get("DestinationDetails") or {}).get("CloudWatchLogsDetails") or {})
    assert cfg.get("DestinationType") == "cloudwatch-logs", (
        f"the slow-log delivery config must report DestinationType='cloudwatch-logs', got "
        f"{cfg.get('DestinationType')!r}: {cfg!r}"
    )
    assert details.get("LogGroup") == log_group, (
        f"the slow-log delivery config must name the log group it was given: expected "
        f"{log_group!r}, got {details.get('LogGroup')!r}. A config pointing somewhere else would "
        f"make every absence assertion below trivially true"
    )
    assert cfg.get("LogFormat") == "json", (
        f"the delivery config must report LogFormat='json', got {cfg.get('LogFormat')!r}; the "
        f"record assertions below parse JSON"
    )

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

    # The engine must actually be recording before delivery can be demanded.
    _await_engine_recording(prober, host, port,
                            budget_s=_budget_s(ctx, _PROPAGATION_BUDGET_S), ctx=ctx)

    key = ctx.unique_name("sim2real:dlv:")
    since_ms = int(time.time() * 1000) - 60_000  # a minute of slack for clock skew

    seeded = _one(prober, host, port, [["SET", key, "delivery-probe"], [_VERB_BEFORE, key, "0", "-1"]],
                  label="arm-before")
    assert seeded[0] == b"+OK\r\n", (
        f"[{prober.label}] the SET seeding the marker read must return +OK, got {seeded[0]!r}"
    )
    assert seeded[1] == _bulk("delivery-probe"), (
        f"[{prober.label}] {_VERB_BEFORE} over the whole value must return "
        f"{_bulk('delivery-probe')!r}, got {seeded[1]!r}. The command whose delivery is asserted "
        f"below must itself have executed"
    )
    record, latency_s = _await_delivery(
        logs, log_group, cluster_id, _VERB_BEFORE, since_ms,
        budget_s=_budget_s(ctx, _DELIVERY_BUDGET_S), ctx=ctx,
        why=(
            f"the cluster reports an ACTIVE slow-log delivery config to {log_group!r}, the engine "
            f"reports {_SLOWLOG_THRESHOLD}=0 so every command is recorded, and a {_VERB_BEFORE} was "
            f"executed against {host}:{port}. A control plane that accepts a delivery configuration "
            f"and delivers nothing is the exact failure this check exists to detect"
        ),
    )

    # The record must be ours, established without the key name, which AWS redacts.
    assert record.get("CacheClusterId") == cluster_id, (
        f"the delivered record must carry CacheClusterId={cluster_id!r}, got {record!r}"
    )
    client_addr = str(record.get("ClientAddress") or "")
    client_ip = client_addr.rsplit(":", 1)[0]
    try:
        inside = ipaddress.ip_address(client_ip) in ipaddress.ip_network(net["cidr"])
    except ValueError:
        inside = False
    assert inside, (
        f"the delivered record's ClientAddress {client_addr!r} is not inside the executor VPC CIDR "
        f"{net['cidr']}, which was chosen at random seconds before the cluster was created. The "
        f"command was issued from a Lambda ENI in that VPC, so a record that did not come from our "
        f"connection is a synthesised record rather than a delivered one. Full record: {record!r}"
    )
    for field in ("CacheNodeId", "Id", "Timestamp", "Duration (us)"):
        assert field in record, (
            f"the delivered slow-log record is missing the documented field {field!r}; AWS's "
            f"published JSON shape is CacheClusterId, CacheNodeId, Id, Timestamp, 'Duration (us)', "
            f"Command, ClientAddress, ClientName. Got {sorted(record)!r} in {record!r}"
        )

    ec.modify_cache_cluster(
        CacheClusterId=cluster_id,
        ApplyImmediately=True,  # REQUIRED for every log-delivery modification, per the docs
        LogDeliveryConfigurations=[_slowlog_delivery(log_group, enabled=False)],
    )
    _await_slowlog_config(ec, cluster_id, want_active=False,
                          budget_s=_budget_s(ctx, _CONFIG_SETTLE_BUDGET_S), ctx=ctx)
    _wait_cluster_available(ec, cluster_id,
                            timeout_s=_budget_s(ctx, _CONFIG_SETTLE_BUDGET_S), ctx=ctx)

    # Entries recorded before the disable can still be in flight, so let the backlog land before
    # taking the baseline; quiet for one measured latency (floored at 30s) counts as drained.
    quiet_s = max(30.0, latency_s)
    baseline = _await_drained(logs, log_group, cluster_id, since_ms, quiet_s=quiet_s,
                              timeout_s=_budget_s(ctx, quiet_s + _DELIVERY_BUDGET_S), ctx=ctx)

    withheld = _one(prober, host, port, [[_VERB_WITHHELD, key]], label="arm-withheld")
    assert _resp_int(withheld[0], source=prober.label, cmd=_VERB_WITHHELD) == len("delivery-probe"), (
        f"[{prober.label}] the withheld arm's {_VERB_WITHHELD} must itself have executed and "
        f"returned {len('delivery-probe')}, got {withheld[0]!r}. An absence assertion about a "
        f"command that never ran proves nothing"
    )

    # Polled so a forbidden record fails the check at once; the count needs the full window.
    window_s = min(_ABSENCE_CEILING_S, max(_ABSENCE_FLOOR_S, 3 * latency_s))
    deadline = time.monotonic() + window_s
    records: list[dict] = []
    while time.monotonic() < deadline:
        time.sleep(_POLL_S)
        records = _delivered(logs, log_group, cluster_id, since_ms)
        early = [r for r in records if _verb_of(r) == _VERB_WITHHELD]
        assert not early, (
            f"slow-log delivery was DISABLED and a record for the withheld verb "
            f"{_VERB_WITHHELD!r} arrived at {log_group!r} after only "
            f"{window_s - (deadline - time.monotonic()):.0f}s of the {window_s:.0f}s window: "
            f"{early[:3]!r}. A disabled delivery configuration must stop the stream"
        )
    withheld_hits = [r for r in records if _verb_of(r) == _VERB_WITHHELD]
    assert not withheld_hits, (
        f"slow-log delivery was DISABLED (ApplyImmediately=True, and the cluster stopped reporting "
        f"an active config), yet {len(withheld_hits)} record(s) for the withheld verb "
        f"{_VERB_WITHHELD!r} still reached {log_group!r}: {withheld_hits[:3]!r}. The window held was "
        f"{window_s:.0f}s, three times the {latency_s:.1f}s the positive arm actually took on this "
        f"same wiring, so this is not a slow delivery"
    )
    # The second independent observable: nothing NEW arrived at all, not merely nothing matching.
    assert len(records) == baseline, (
        f"slow-log delivery was disabled and the number of delivered records for {cluster_id!r} "
        f"still grew from {baseline} to {len(records)} over {window_s:.0f}s. Verbs newly delivered: "
        f"{sorted({_verb_of(r) for r in records})!r}. A disabled configuration must stop the stream, "
        f"not just filter one command out of it"
    )

    ec.modify_cache_cluster(
        CacheClusterId=cluster_id,
        ApplyImmediately=True,
        LogDeliveryConfigurations=[_slowlog_delivery(log_group, enabled=True)],
    )
    reactivated = _await_slowlog_config(ec, cluster_id, want_active=True,
                                        budget_s=_budget_s(ctx, _CONFIG_SETTLE_BUDGET_S), ctx=ctx)
    _wait_cluster_available(ec, cluster_id,
                            timeout_s=_budget_s(ctx, _CONFIG_SETTLE_BUDGET_S), ctx=ctx)
    assert reactivated is not None and reactivated.get("Status") == "active", (
        f"re-enabling slow-log delivery must return the config to Status='active', got "
        f"{reactivated!r}"
    )

    after = _one(prober, host, port, [[_VERB_AFTER, key]], label="arm-after")
    assert after[0] == b"+string\r\n", (
        f"[{prober.label}] {_VERB_AFTER} on a string key must answer the simple string +string, got "
        f"{after[0]!r}. The command whose restored delivery is asserted below must itself have "
        f"executed"
    )
    release_executor()

    # Separates "delivery was suppressed" from "no delivery path", which passes the absence leg.
    restored_record, restored_s = _await_delivery(
        logs, log_group, cluster_id, _VERB_AFTER, since_ms,
        budget_s=_budget_s(ctx, _DELIVERY_BUDGET_S), ctx=ctx,
        why=(
            f"delivery was re-enabled and the cluster reports Status='active' again. The withheld "
            f"verb {_VERB_WITHHELD!r} was correctly absent for {window_s:.0f}s, but a target with no "
            f"delivery path at all would also have produced that absence -- so the stream must now "
            f"be demonstrably back. The positive arm's latency was {latency_s:.1f}s"
        ),
    )
    assert restored_record.get("CacheClusterId") == cluster_id, (
        f"the restored record must carry CacheClusterId={cluster_id!r}, got {restored_record!r}"
    )
    assert _verb_of(restored_record) == _VERB_AFTER, (
        f"the restored record's Command must begin with {_VERB_AFTER!r}, got "
        f"{restored_record.get('Command')!r}. Delivery latencies measured this run: {latency_s:.1f}s "
        f"before the disable, {restored_s:.1f}s after the re-enable, with {window_s:.0f}s of proven "
        f"absence in between"
    )


# Resources in a VPC delete asynchronously and leave ENIs behind, so DeleteSubnet /
# DeleteSecurityGroup / DeleteVpc fail with DependencyViolation until they leave. Wait (bounded),
# retry inside the window, and raise naming the ENIs still attached.
_NET_TEARDOWN_S = 1740.0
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
        _time.sleep(2)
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
        _time.sleep(2)


def _net_enis(client, flt):
    from botocore.exceptions import ClientError as _ClientError

    if not flt:
        return []
    try:
        enis = client.describe_network_interfaces(Filters=flt)["NetworkInterfaces"]
    except _ClientError:
        return []  # a diagnostic only: the delete itself still reports its own failure
    return [
        f"{e['NetworkInterfaceId']}:{e.get('InterfaceType')}:{e.get('RequesterId', '')}:"
        f"{e.get('Description', '')[:60]}"
        for e in enis
    ]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
