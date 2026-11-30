"""elasticache-redis-roundtrip-in-vpc."""
from __future__ import annotations

import base64
import errno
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

CHECK = "elasticache-redis-roundtrip-in-vpc"
GROUP = 'cache-cluster'
SERVICES = ['elasticache']

_REDIS_PORT = 6379
_NODE_TYPE = "cache.t3.micro"

# The in-VPC executor network is free and found by this tag and REUSED: a Lambda with VpcConfig
# leaves Hyperplane ENIs holding the subnet for up to ~20 minutes after the function is deleted.
_INFRA_TAG_KEY = "sim2real:infra"
_INFRA_TAG_VALUE = "invpc-executor"

_MANAGED_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
    {"Key": _INFRA_TAG_KEY, "Value": _INFRA_TAG_VALUE},
]

# Adds the ec2:*NetworkInterface actions to AWSLambdaBasicExecutionRole's; without them
# CreateFunction with VpcConfig is rejected synchronously.
_VPC_ACCESS_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaVPCAccessExecutionRole"

# Prefix for a native data-plane failure: the endpoint was advertised but does not speak Redis.
DATAPLANE_MARKER = "DATAPLANE_UNIMPLEMENTED"


# The RESP2 codec, DNS prober and route lookup live in _HANDLER_SRC, the Lambda package source.
# The runner-side probe compiles the same string (see _local_client), so both paths run identical
# client code.

_HANDLER_SRC = r'''"""In-VPC probe executed by AWS Lambda inside the ElastiCache cluster's VPC.

This is the T3 executor. It is deliberately DUMB: it opens sockets, returns raw bytes, and
makes **no assertions**. Every assertion lives in the check
(`check_elasticache_redis_roundtrip_in_vpc.py`), for three reasons:

1. The check's own assertions decide the verdict. An assertion that fires inside the Lambda reports as
   `FunctionError: Unhandled`, and the interesting bytes are then only in the function's log
   group — i.e. in a place the check never reads.
2. Raw reply bytes are the whole point (`$-1` vs `$0\\r\\n\\r\\n`). Anything that parses them
   into a Python value on this side has already destroyed the evidence.
3. Changing an assertion must not require redeploying a function. The handler's contract is
   "commands in, raw replies out" and it is stable.

Two operations:

  {"op": "selftest", "nonce": <hex>, "resolver": "10.20.0.2",
   "probe_host": <host|null>, "probe_port": <int>, "dns_name": "amazonaws.com"}
      -> evidence that (a) THIS code executed and (b) it executed with a network vantage point
         inside the caller's VPC. See `_route_source_ip` and `_dns_query` for why each half is
         load-bearing.

  {"op": "resp", "host": <str>, "port": <int>, "commands": [["PING"], ["SET", "k", "v"], ...]}
      -> {"ok": true, "replies": [<base64 raw reply bytes>, ...], ...}
         or {"ok": false, "stage": "connect"|"io"|"framing", ...}

NEVER raises out of `handler`: an exception would surface as `FunctionError` and cost the check
the structured evidence it needs to attribute the failure. Every failure is a return value.

Pure stdlib on purpose. `redis-py` is pure Python and would zip with no layer, but it is not
needed here and importing it would cost more than it buys — see DESIGN.md section
"Pure-Python client, and why Redis does not need one".
"""

from __future__ import annotations

import base64
import hashlib
import os
import random
import socket
import struct
import sys
import time

_CONNECT_TIMEOUT_S = 5
_IO_TIMEOUT_S = 5
_DNS_TIMEOUT_S = 3


# ---------------------------------------------------------------- network vantage point


def _route_source_ip(host: str, port: int) -> str:
    """The source address the kernel WOULD use to reach ``host:port``.

    `connect()` on a UDP socket sends no packets — it only performs a route lookup and binds
    the local end — so this is free and cannot be satisfied by anything listening at the far
    end. **Pass an IP literal**: on a hostname the call blocks in `getaddrinfo` instead, which
    `settimeout` does not bound because no socket I/O is involved. Two outcomes both carry
    information:

      * returns an address  -> a route to `host` exists, and this is the address packets to it
                               would carry (so the check can test it against its subnet CIDR)
      * raises OSError      -> ENETUNREACH / EHOSTUNREACH, i.e. no route at all, which is what
                               an execution environment that was never attached to the VPC
                               looks like
    """
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((host, int(port)))
        return s.getsockname()[0]
    finally:
        s.close()


def _dns_query(resolver: str, name: str, timeout: float = _DNS_TIMEOUT_S) -> tuple[int, int]:
    """One hand-framed DNS A query straight at ``resolver``. Returns ``(rcode, ancount)``.

    Hand-framed rather than `socket.gethostbyname` because the RESOLVER IS THE SUBJECT: this
    must go to the address the caller nominated (the VPC's CIDR base + 2, where the Route 53
    Resolver lives) and not to whatever `/etc/resolv.conf` happens to say. That address is
    answerable ONLY from inside that VPC and needs no NAT gateway and no internet route, which
    makes an rcode of 0 from it the cheapest available proof of VPC attachment.

    ~15 lines of `struct`, no dependency: header (id, flags=recursion-desired, qdcount=1),
    QNAME as length-prefixed labels, QTYPE=A, QCLASS=IN.

    Because this reply is the load-bearing "we are inside the VPC" signal, the datagram we accept is
    validated on three counts, not one: it came from the resolver we nominated (the socket is
    unconnected, so the kernel would otherwise hand back a datagram from ANY source), it is a
    response rather than a stray query, and it carries our transaction id. Checking only the 16-bit
    id would let an unrelated or spoofed datagram stand in as proof of VPC attachment.

    Non-matching datagrams are SKIPPED rather than fatal, until the deadline. Rejecting outright
    would be its own false negative: on an unconnected socket a stray, duplicated or out-of-order
    datagram arriving first would discard the legitimate reply behind it and report "not in the
    VPC" for a network that is in fact attached.
    """
    qid = random.randrange(1, 0xFFFF)
    header = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(p)]) + p for p in (lbl.encode() for lbl in name.split("."))) + b"\x00"
    packet = header + qname + struct.pack(">HH", 1, 1)

    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    deadline = time.monotonic() + timeout
    try:
        s.sendto(packet, (resolver, 53))
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ValueError(
                    f"no DNS reply from {resolver} matching id {qid} within {timeout}s"
                )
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


class _Resp:
    """A minimal RESP2 connection: send one command, return the RAW reply bytes.

    Raw bytes on purpose — the semantics live in the framing (`+OK\\r\\n` vs `$-1\\r\\n` vs
    `$0\\r\\n\\r\\n` vs `:-2\\r\\n`), and any client library normalises all of those into
    `None` / `''` / `-2` and hides the single most consequential Redis emulation bug, which is
    conflating "key absent" with "key present and empty".

    Form follows the shipped
    `behavioral/elasticache/check_cache_cluster_resp_protocol_round_trip_over_socket.py`, which
    already argued this case and is verified. Keeping the codec identical is deliberate: the
    two checks then differ ONLY in where the socket is opened from.
    """

    def __init__(self, host, port):
        self.sock = socket.create_connection((host, int(port)), timeout=_CONNECT_TIMEOUT_S)
        self.sock.settimeout(_IO_TIMEOUT_S)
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

        ``framing_understood`` is False for a reply type this codec does not frame (an array,
        or a byte that is not a RESP type at all). The bytes read so far are still returned —
        never discarded and never raised — because those bytes ARE the finding, and the check's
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
        return first, False


def _resp_batch(host, port, commands) -> dict:
    """Run ``commands`` in order against ``host:port``; return raw replies, base64'd.

    Serial, never pipelined: each reply is read to completion before the next command is sent,
    so a reply can never be attributed to the wrong command.

    The endpoint arrives as a DNS name (ElastiCache hands back an `Address`), so it is resolved
    ONCE here and only the literal is passed on. Two reasons: `_route_source_ip` is only the
    free, non-blocking route lookup it claims to be when it is given a literal — on a name, UDP
    `connect()` blocks in `getaddrinfo`, which `settimeout` does not bound — and resolving once
    stops the name being looked up a second time by `_Resp`, which could otherwise reach a
    different address than the one whose route we measured.
    """
    try:
        ip = socket.gethostbyname(host)
    except OSError as exc:
        # A name that will not resolve is its own answer, and a distinct one: the endpoint was
        # published but nothing backs it in DNS.
        return {
            "ok": False,
            "stage": "resolve",
            "errno": getattr(exc, "errno", None),
            "error": f"{type(exc).__name__}: {exc}",
            "host": host,
            "src_ip": None,
            "src_ip_error": None,
            "replies": [],
        }

    src_ip, src_err = None, None
    try:
        src_ip = _route_source_ip(ip, port)
    except OSError as exc:
        src_err = f"{type(exc).__name__}: errno={exc.errno} {exc}"

    try:
        conn = _Resp(ip, port)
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
            raw, understood = conn.call(*cmd)
            replies.append(base64.b64encode(raw).decode())
            if not understood:
                framing_ok, stopped_at = False, i
                break
            if str(cmd[0]).upper() == "EXPIRE":
                # Let the clock move past the millisecond the deadline was set in, so a PTTL that
                # follows reads strictly below the full timeout.
                time.sleep(0.005)
    except (OSError, socket.timeout, ConnectionError) as exc:
        return {
            "ok": False,
            "stage": "io",
            "errno": getattr(exc, "errno", None),
            "error": f"{type(exc).__name__}: {exc}",
            "src_ip": src_ip,
            "src_ip_error": src_err,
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
        "replies": replies,
    }


# ---------------------------------------------------------------- entry point


def _selftest(event: dict) -> dict:
    """Prove (a) this code ran and (b) it ran inside the caller's VPC.

    (a) is the nonce digest. An emulator that accepts `CreateFunction` and `Invoke` but does
    not execute the zip cannot produce sha256 over a value it never saw. The digest covers the
    OTHER reported fields too, so a target that runs the code and then rewrites the response
    invalidates its own proof.

    (b) is two independent signals, because neither is conclusive alone:
        `src_ip`  the address a packet to an in-VPC target would leave from. The check tests it
                  against the CIDR of the VPC it passed in `VpcConfig`.
        `rcode`   a DNS answer from the VPC resolver at CIDR-base+2, an address that only
                  exists inside that VPC.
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
        except Exception as exc:  # noqa: BLE001 — every failure is a return value, never a raise
            dns_err = f"{type(exc).__name__}: {exc}"

    hostname_ip = None
    try:
        hostname_ip = socket.gethostbyname(socket.gethostname())
    except OSError:
        pass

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
        "hostname_ip": hostname_ip,
        "runtime": {
            "python": sys.version.split()[0],
            "function": os.environ.get("AWS_LAMBDA_FUNCTION_NAME"),
            "exec_env": os.environ.get("AWS_EXECUTION_ENV"),
            "region": os.environ.get("AWS_REGION"),
        },
    }


def handler(event, context):  # noqa: ARG001 — Lambda signature
    op = (event or {}).get("op")
    try:
        if op == "selftest":
            return _selftest(event)
        if op == "resp":
            return _resp_batch(event["host"], event["port"], event["commands"])
        return {"ok": False, "stage": "dispatch", "error": f"unknown op {op!r}"}
    except Exception as exc:  # noqa: BLE001 — see the module docstring: never raise
        import traceback

        return {
            "ok": False,
            "stage": "handler",
            "error": f"{type(exc).__name__}: {exc}",
            "traceback": traceback.format_exc()[-1200:],
        }
'''

_LOCAL_NS: dict = {}


def _local_client() -> dict:
    """Compile _HANDLER_SRC in THIS process and return its namespace.

    The runner and the in-VPC Lambda then drive `_resp_batch` from the same source, so a
    disagreement between them is about the network, never the client.
    """
    if not _LOCAL_NS:
        exec(compile(_HANDLER_SRC, "<invpc-handler>", "exec"), _LOCAL_NS)  # noqa: S102
    return _LOCAL_NS


def _dp_fail(msg: str) -> AssertionError:
    """The native data-plane fidelity FAIL.

    Returned rather than raised so a call site keeps its `from exc` chaining.
    """
    return AssertionError(f"{DATAPLANE_MARKER}: {msg}")


# Returned by _cluster_endpoint when node info never populated, distinct from (None, None) so a
# wait that ran out is never graded as a data-plane gap.
_NODE_INFO_TIMEOUT = object()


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
    """Every page of `op`, flattened on `key`, so other resources in the account cannot push ours
    past the first page."""
    try:
        pager = client.get_paginator(op)
    except Exception:  # noqa: BLE001 — no paginator modeled; fall back to one call
        return getattr(client, op)(**kwargs).get(key, [])
    out = []
    for page in pager.paginate(**kwargs):
        out.extend(page.get(key, []))
    return out


# ---- the reusable executor network ----------------------------------------------------------


# A lost race to create the shared executor subnet: both racers derive the same CIDR, so the loser
# adopts.
_SUBNET_RACE_LOST = frozenset({"InvalidSubnet.Conflict", "InvalidSubnetRange.Conflict"})

# Errors that must never be read as "this target cannot tag-filter": treating them as a miss would
# create a new retained VPC per run.
_DESCRIBE_MUST_NOT_SWALLOW = frozenset({
    "RequestLimitExceeded", "Throttling", "ThrottlingException", "TooManyRequestsException",
    "UnauthorizedOperation", "AccessDenied", "AccessDeniedException", "AuthFailure",
    "OptInRequired", "RequestExpired", "InvalidClientTokenId", "UnrecognizedClientException",
})


def _tag_filter():
    return [{"Name": f"tag:{_INFRA_TAG_KEY}", "Values": [_INFRA_TAG_VALUE]}]


def _has_self_ingress(ec2, sg_id: str) -> bool:
    """Does sg_id already admit the Redis port FROM ITSELF?

    Matched on the group pair, not a CIDR: the self-reference proves packets came from our ENI.
    """
    groups = _paginate(ec2, "describe_security_groups", "SecurityGroups", GroupIds=[sg_id])
    for perm in (groups[0].get("IpPermissions", []) if groups else []):
        if perm.get("IpProtocol") != "tcp":
            continue
        lo, hi = perm.get("FromPort"), perm.get("ToPort")
        if lo is None or hi is None or not (lo <= _REDIS_PORT <= hi):
            continue
        if any(p.get("GroupId") == sg_id for p in perm.get("UserIdGroupPairs", [])):
            return True
    return False


def _ensure_self_ingress(ec2, sg_id: str) -> None:
    """Authorize the self-referencing Redis-port rule on sg_id unless it is already there.

    Idempotent so a reused group whose rule is missing is healed rather than reused broken.
    """
    if _has_self_ingress(ec2, sg_id):
        return
    try:
        ec2.authorize_security_group_ingress(
            GroupId=sg_id,
            IpPermissions=[{
                "IpProtocol": "tcp",
                "FromPort": _REDIS_PORT,
                "ToPort": _REDIS_PORT,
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
    assert _has_self_ingress(ec2, sg_id), (
        f"{sg_id} still does not admit tcp/{_REDIS_PORT} from itself after authorizing; the "
        "round trip below could not distinguish this from a broken data plane"
    )


def _ensure_dns_attributes(ec2, vpc_id: str) -> None:
    """Turn on both DNS attributes, on a reused VPC as well as a new one.

    The VPC resolver answer is one of the in-VPC proofs; `EnableDnsHostnames` defaults off.
    """
    for attr in ("EnableDnsSupport", "EnableDnsHostnames"):
        ec2.modify_vpc_attribute(VpcId=vpc_id, **{attr: {"Value": True}})


def _tagged_subnets(ec2, vpc_id: str) -> list:
    return _paginate(
        ec2, "describe_subnets", "Subnets",
        Filters=_tag_filter() + [{"Name": "vpc-id", "Values": [vpc_id]}],
    )


def _ensure_subnets(ec2, vpc_id: str, cidr: str, existing: list, want: int = 2) -> list[str]:
    """The executor subnets, completed to `want` DISTINCT availability zones.

    Two zones let ElastiCache choose, so one zone without node capacity costs nothing; a region
    with one usable zone yields one subnet.
    """
    subnet_ids = [s["SubnetId"] for s in existing]
    azs_used = {s.get("AvailabilityZone") for s in existing} - {None}
    octets_used = {
        int(s["CidrBlock"].split(".")[2]) for s in existing if s.get("CidrBlock")
    }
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
            # Concurrent runs compute the same deterministic CIDR; the loser adopts the winner's.
            if _code_of(exc) not in _SUBNET_RACE_LOST:
                raise
            return sorted(s["SubnetId"] for s in _tagged_subnets(ec2, vpc_id)) or subnet_ids
        azs_used.add(az)
        octets_used.add(octet)
    assert subnet_ids, f"created no subnet in {vpc_id}"
    return sorted(subnet_ids)


def _ensure_security_group(ctx, ec2, vpc_id: str, existing: list) -> str:
    """The executor security group, created if absent, always carrying the self-ingress rule.

    Both the Lambda ENI and the cache node join this group, and ingress admits only group members,
    so a successful connect proves the packets came from an ENI we attached.
    """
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
    _ensure_self_ingress(ec2, sg_id)
    return sg_id


def _find_infra_network(ctx, ec2) -> dict | None:
    """The tagged executor VPC, COMPLETED where it is partial. None only if no tagged VPC exists.

    Lowest VpcId wins so a duplicate is inert; a partial network is completed rather than replaced
    so retained VPCs cannot accumulate.
    """
    try:
        vpcs = _paginate(
            ec2, "describe_vpcs", "Vpcs",
            Filters=_tag_filter() + [{"Name": "state", "Values": ["available"]}],
        )
    except ClientError as exc:
        # A target that cannot tag-filter gets a fresh network; a throttle or IAM gap must raise,
        # or a persistently failing describe would mint a retained VPC every run.
        if _code_of(exc) in _DESCRIBE_MUST_NOT_SWALLOW:
            raise
        return None
    if not vpcs:
        return None
    vpc = sorted(vpcs, key=lambda v: v["VpcId"])[0]
    vpc_id = vpc["VpcId"]
    cidr = vpc.get("CidrBlock")
    # A VPC with no CIDR cannot be completed — the subnet addresses and the resolver address are
    # both derived from it — so this is the one irreparable shape, and it is not reachable on real
    # AWS, where CidrBlock is always present.
    if not cidr:
        return None
    subnets = _paginate(
        ec2, "describe_subnets", "Subnets",
        Filters=_tag_filter() + [{"Name": "vpc-id", "Values": [vpc_id]}],
    )
    groups = _paginate(
        ec2, "describe_security_groups", "SecurityGroups",
        Filters=_tag_filter() + [{"Name": "vpc-id", "Values": [vpc_id]}],
    )
    # Complete rather than reject a partial leftover network.
    _ensure_dns_attributes(ec2, vpc_id)
    return {
        "vpc_id": vpc_id,
        "cidr": cidr,
        "resolver": str(ipaddress.ip_network(cidr).network_address + 2),
        "subnet_ids": _ensure_subnets(ec2, vpc_id, cidr, subnets),
        "sg_id": _ensure_security_group(ctx, ec2, vpc_id, groups),
        "created": False,
    }


def _usable_azs(ec2, want: int = 2) -> list[str]:
    """`want` availability zones this account can place a subnet in.

    ElastiCache has no per-AZ node-type offering catalogue, so two zones go in the subnet group and
    ElastiCache chooses. Never a hardcoded zone name: AZ names are per-account aliases.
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
        "this region cannot host the in-VPC executor"
    )
    return names[:want]


def _create_infra_network(ctx, ec2) -> dict:
    """Build a fresh, retained executor VPC tagged for reuse.

    Everything inside it goes through the same `_ensure_*` helpers the reuse path calls.
    """
    # A randomized second octet makes the "source address is inside our VPC" assertion sharp.
    cidr = f"10.{random.randrange(20, 250)}.0.0/16"
    vpc_id = ec2.create_vpc(
        CidrBlock=cidr,
        TagSpecifications=[{"ResourceType": "vpc", "Tags": _MANAGED_TAGS}],
    )["Vpc"]["VpcId"]

    _ensure_dns_attributes(ec2, vpc_id)
    return {
        "vpc_id": vpc_id,
        "cidr": cidr,
        "resolver": str(ipaddress.ip_network(cidr).network_address + 2),
        "subnet_ids": _ensure_subnets(ec2, vpc_id, cidr, []),
        "sg_id": _ensure_security_group(ctx, ec2, vpc_id, []),
        "created": True,
    }


def _ensure_cache_subnet_group(ctx, ec, net: dict) -> str:
    """The cache subnet group for the executor network, reused when the network is.

    Retained so teardown never waits for the node to delete (CacheSubnetGroupInUse).
    """
    name = f"sim2real-invpc-{net['vpc_id']}"[:255]
    try:
        existing = ec.describe_cache_subnet_groups(CacheSubnetGroupName=name)
        found = (existing.get("CacheSubnetGroups") or [None])[0]
        if found:
            # Complete, not merely find: a group built when the network had one subnet would
            # otherwise stay single-AZ.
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
            # The name derives from the VPC id, so concurrent runs both create; the loser adopts.
        if _code_of(exc) != "CacheSubnetGroupAlreadyExists":
            raise
        return name
    return name


# ---- the executor: role + function ---------------------------------------------------------


_LAMBDA_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}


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
    """The whole deployment package: one stdlib-only file, no dependency, no layer."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(filename, src)
    return buf.getvalue()


_ROLE_NOT_READY = ("cannot be assumed", "does not have permissions", "CreateNetworkInterface")


def _deploy_executor(ctx, lam, net: dict, role_arn: str) -> tuple[str, dict]:
    """CreateFunction with VpcConfig, retried through IAM propagation, then wait Active.

    A just-created role is briefly rejected by CreateFunction with InvalidParameterValue.
    """
    name = ctx.unique_name("sim2real-behav-invpc-fn-")
    kwargs = dict(
        FunctionName=name,
        Runtime="python3.12",
        Handler="index.handler",
        Role=role_arn,
        Code={"ZipFile": _make_zip(_HANDLER_SRC)},
        MemorySize=256,
        Timeout=60,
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
            raise TimeoutError(f"the in-VPC executor {name} reaching State=Active: the run budget ended first; not graded")
        raise _never_ready(
            f"the in-VPC executor {name} did not reach State=Active within the bounded wait "
            f"(a first Hyperplane ENI in a fresh subnet/security-group pair is the slow part)",
        )
    if last["State"] != "Active":
        raise _no_executor(
            f"{name} entered State={last['State']!r}: {last.get('StateReason')!r}",
        )
    cfg_vpc = last.get("VpcConfig") or {}
    return name, cfg_vpc


def _delete_function(ctx, lam, name: str):
    """Delete the function and its log group. Lambda releases the Hyperplane ENI asynchronously,
    and nothing here waits for it."""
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
        FunctionName=fn,
        InvocationType="RequestResponse",
        Payload=json.dumps(payload).encode(),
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
    """Run the selftest before anything billable exists. Returns (evidence, in_vpc, reason).

    A nonce digest proves the code ran; a source address in the VPC CIDR or any reply from the VPC
    resolver at CIDR-base+2 proves it ran inside the VPC.
    """
    nonce = secrets.token_hex(16)
    ev = _invoke(ctx, lam, fn, {
        "op": "selftest",
        "nonce": nonce,
        "resolver": net["resolver"],
        "probe_host": net["resolver"],
        "probe_port": 53,
        "dns_name": "amazonaws.com",
    })

    # --- claim 1: our code executed -----------------------------------------------------
    expected = hashlib.sha256(
        f"{nonce}|{ev.get('src_ip')}|{ev.get('resolver_rcode')}".encode()
    ).hexdigest()
    if ev.get("nonce") != nonce or ev.get("proof") != expected:
        raise _no_executor(
            f"the invoke returned {ev!r}, which does not carry sha256 over the nonce "
            f"{nonce!r} bound to the network fields it reported (expected proof {expected!r}); "
            "the target accepted CreateFunction and Invoke but did not execute the package",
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


# ---- the RESP round trip -------------------------------------------------------------------

_VALUE = "sim2real-value"
# Indexes of the _resp_plan replies whose assertion is not a byte-equality.
_I_MISSING, _I_EMPTY, _I_TTL, _I_PTTL = 3, 5, 9, 10


def _resp_plan(prefix: str):
    """(command, expected raw reply bytes or None, why) - one row per command, in order.

    Expiry is graded deterministically: PTTL must be in milliseconds, and PERSIST must actually
    remove the timeout.
    """
    key, empty, missing = f"{prefix}:k", f"{prefix}:empty", f"{prefix}:missing"
    got = b"$%d\r\n%s\r\n" % (len(_VALUE), _VALUE.encode())
    return [
        (["PING"], b"+PONG\r\n",
         "PING must return the simple string +PONG; TCP alone is not the Redis protocol"),
        (["SET", key, _VALUE], b"+OK\r\n", "SET must return +OK"),
        (["GET", key], got,
         "GET must return the value as a length-prefixed bulk string; the data plane did not "
         "durably store it"),
        (["GET", missing], b"$-1\r\n",
         "GET on a key that was never written must return the NULL bulk string $-1"),
        (["SET", empty, ""], b"+OK\r\n", "SET of the empty string must return +OK"),
        (["GET", empty], b"$0\r\n\r\n",
         "GET on a key holding the empty string must return $0 with an empty payload"),
        (["TTL", key], b":-1\r\n", "TTL on a key with no expiry must return the integer -1"),
        (["TTL", missing], b":-2\r\n",
         "TTL on a key that does not exist must return -2, distinctly from the -1 that means "
         "'exists, no expiry'"),
        (["EXPIRE", key, "100"], b":1\r\n", "EXPIRE on an existing key must return 1"),
        (["TTL", key], None, "after EXPIRE 100, TTL must report seconds in (0, 100]"),
        (["PTTL", key], None, "after EXPIRE 100, PTTL must report MILLISECONDS, not seconds"),
        (["PERSIST", key], b":1\r\n",
         "PERSIST on a key that HAS a timeout must return 1"),
        (["TTL", key], b":-1\r\n",
         "after PERSIST the timeout must be gone, so TTL must return -1 (exists, no expiry) — a "
         "PERSIST that reports success without removing the timeout is a stub"),
        (["PERSIST", key], b":0\r\n",
         "PERSIST on a key with no timeout must return 0, not 1"),
    ]


def _resp_int(raw: bytes, *, source: str, cmd: str) -> int:
    """The integer in a RESP2 ``:<n>\\r\\n`` reply; a non-numeric payload fails as an assertion."""
    assert raw.startswith(b":") and raw.endswith(b"\r\n"), (
        f"[{source}] {cmd} must return a RESP integer reply (:<n>\\r\\n), got {raw!r}"
    )
    body = raw[1:-2]
    try:
        return int(body)
    except ValueError:
        raise AssertionError(
            f"[{source}] {cmd} framed an integer reply but its payload is not an integer: "
            f"{raw!r}. A client's int conversion would raise on this"
        ) from None


def _assert_resp(source: str, prefix: str, replies: list[str]) -> None:
    """Assert the whole plan against one source's raw replies. All assertions live here."""
    plan = _resp_plan(prefix)
    # Tie each index constant to its command so a reordered _resp_plan fails loudly.
    for idx, verb, suffix in (
        (_I_MISSING, "GET", ":missing"),
        (_I_EMPTY, "GET", ":empty"),
        (_I_TTL, "TTL", ":k"),
        (_I_PTTL, "PTTL", ":k"),
    ):
        row = plan[idx][0]
        assert row[0] == verb and row[1].endswith(suffix), (
            f"index constant {idx} has drifted from _resp_plan: expected {verb} on a key ending "
            f"{suffix!r}, found {row!r}. The TTL/PTTL/empty-vs-missing grading would have been "
            f"applied to the wrong reply"
        )
    raws = [base64.b64decode(r) for r in replies]
    # `raws` can be empty here, so the message indexes nothing.
    assert len(raws) == len(plan), (
        f"[{source}] the endpoint framed {len(raws)} of {len(plan)} replies. The probe stops at "
        f"the first reply type RESP2 does not define, so a short list means the endpoint answered "
        f"with something that is not a RESP reply. Commands sent: "
        f"{[cmd for cmd, _, _ in plan]!r}. Raw replies received: {raws!r}"
    )
    for (cmd, expected, why), raw in zip(plan, raws):
        if expected is not None:
            assert raw == expected, f"[{source}] {cmd!r}: {why} — expected {expected!r}, got {raw!r}"

    ttl = _resp_int(raws[_I_TTL], source=source, cmd="TTL")
    assert 0 < ttl <= 100, (
        f"[{source}] after EXPIRE 100, TTL must report remaining SECONDS in (0, 100], got {ttl}"
    )

    pttl = _resp_int(raws[_I_PTTL], source=source, cmd="PTTL")
    # Strict bounds: a naive seconds*1000 conversion returns exactly 100000, while real Redis always
    # answers below it.
    assert 1_000 < pttl < 100_000, (
        f"[{source}] after EXPIRE 100, PTTL must report remaining MILLISECONDS — a value in "
        f"(1000, 100000) — got {pttl}. Exactly 100000 means the expiry converted the number it was "
        f"handed rather than storing a deadline; {pttl} == the TTL in seconds means it stored that "
        f"number verbatim. Both are the shape of a stub"
    )
    assert raws[_I_EMPTY] != raws[_I_MISSING], (
        f"[{source}] an absent key and a key holding the empty string returned the SAME reply "
        f"({raws[_I_EMPTY]!r}); conflating them is the single most consequential Redis emulation "
        f"bug, because every client's exists/None logic depends on the difference"
    )


def _probe_outside(ctx, host, port) -> dict:
    """The runner-side RESP batch, retried for up to 10 s while its connect is refused: the
    endpoint that just went 'available' is reachable but not yet listening."""
    commands = [cmd for cmd, _, _ in _resp_plan("sim2real:outside")]
    deadline = time.monotonic() + _budget_s(ctx, 10.0)
    while True:
        outside = _local_client()["_resp_batch"](host, port, commands)
        if outside.get("ok") or outside.get("errno") != errno.ECONNREFUSED:
            return outside
        if time.monotonic() >= deadline:
            return outside
        time.sleep(1)


def _cluster_endpoint(ctx, ec, cluster_id: str):
    """``(Address, Port)`` for the single cache node, or ``_NODE_INFO_TIMEOUT``.

    A timeout is provisioning latency, distinct from an available cluster with an empty endpoint.
    """
    node = _poll(
        lambda: _describe_cluster(ec, cluster_id, ShowCacheNodeInfo=True),
        lambda c: bool((c or {}).get("CacheNodes")),
        timeout_s=_budget_s(ctx, 300),
        interval_s=2,
    )
    if node is None:
        if _budget_spent(ctx):
            raise TimeoutError(f"cache cluster {cluster_id} node info: the run budget ended first; not graded")
        return _NODE_INFO_TIMEOUT
    nodes = node["CacheNodes"]
    assert len(nodes) == 1, f"asked for one cache node, DescribeCacheClusters reports {nodes!r}"
    endpoint = nodes[0].get("Endpoint") or {}
    return endpoint.get("Address"), endpoint.get("Port")


def _describe_cluster(ec, cluster_id: str, **extra):
    try:
        resp = ec.describe_cache_clusters(CacheClusterId=cluster_id, **extra)
    except ClientError as exc:
        if "NotFound" in _code_of(exc):
            return None
        raise
    items = resp.get("CacheClusters", [])
    return items[0] if items else None


def _delete_cluster(ec, cluster_id: str, *, timeout_s: float = 900):
    """Get the billable node deleting; the retained cache subnet group never waits on it."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            ec.delete_cache_cluster(CacheClusterId=cluster_id)
            break
        except ClientError as exc:
            code = _code_of(exc)
            if code == "CacheClusterNotFound":
                return
            # A cluster still `creating` refuses deletion; retrying is the difference between a
            # teardown and a standing bill.
            if code != "InvalidCacheClusterState" or time.monotonic() >= deadline:
                raise
            time.sleep(3)


# sweep:never — provisions a billable ElastiCache replication group; 10-20 min and real spend per run
@tags("axis:happy-path", "cap:c2", "cap:c3", "cap:c4", "concern:data-plane",
      "concern:representation", "dp:native", "plane:data", "sweep:never")
def run(ctx) -> None:
    """A Redis cache cluster's endpoint speaks RESP2 (PING, SET/GET, empty vs missing keys, TTL/PTTL,
    PERSIST) to a client inside its VPC, measured through a VPC Lambda proven to run in that VPC.

    Reference: https://docs.aws.amazon.com/AmazonElastiCache/latest/dg/accessing-elasticache.html
    """

    ec = ctx.client("elasticache")
    ec2 = ctx.client("ec2")
    lam = ctx.client("lambda")

    # ---- 1. the executor network (free, reused) ------------------------------------------
    net = _find_infra_network(ctx, ec2)
    if net is None:
        net = _create_infra_network(ctx, ec2)
    assert net["subnet_ids"], f"executor network {net['vpc_id']} has no subnet: {net!r}"

    # ---- 2. the executor (free) ----------------------------------------------------------
    role_arn = _vpc_exec_role_arn(ctx)
    fn, cfg_vpc = _deploy_executor(ctx, lam, net, role_arn)
    # Round-tripping VpcConfig is necessary but nowhere near sufficient — echoing a field back is
    # the cheapest thing an emulator can do, which is why the real proof is the selftest below.
    assert sorted(cfg_vpc.get("SubnetIds") or []) == sorted(net["subnet_ids"]), (
        f"GetFunctionConfiguration reports VpcConfig.SubnetIds="
        f"{cfg_vpc.get('SubnetIds')!r}, not the {net['subnet_ids']!r} passed to CreateFunction"
    )

    # ---- 3. THE CONTROL STEP, before anything bills --------------------------------------
    evidence, in_vpc, why = _prove_executor_in_vpc(ctx, lam, fn, net)
    if not in_vpc:
        # A proven-executing function that is NOT in the VPC we named is a broken
        # instrument, and there is no point paying for a cache node we could never reach.
        raise _no_executor(
            f"CreateFunction accepted VpcConfig={cfg_vpc!r} and the package ran, but {why}. "
            f"Selftest evidence: {evidence!r}",
        )

    # ---- 4. the subject (billable) --------------------------------------------------------
    subnet_group = _ensure_cache_subnet_group(ctx, ec, net)
    cluster_id = ctx.unique_name("sim2real-behav-ecc-invpc-")
    try:
        created = ec.create_cache_cluster(
            CacheClusterId=cluster_id,
            Engine="redis",
            CacheNodeType=_NODE_TYPE,
            NumCacheNodes=1,
            Port=_REDIS_PORT,
            CacheSubnetGroupName=subnet_group,
            SecurityGroupIds=[net["sg_id"]],
            TransitEncryptionEnabled=False,
            Tags=_MANAGED_TAGS,
        )["CacheCluster"]
    except ClientError as exc:
        if _code_of(exc) != "InsufficientCacheClusterCapacity":
            raise
        raise _no_capacity(
            f"no {_NODE_TYPE} capacity for subnet group {subnet_group} "
            f"(zones {net['subnet_ids']!r}): {_msg_of(exc)}",
        ) from exc
    ctx.on_cleanup(lambda: _delete_cluster(ec, cluster_id))
    assert created["CacheClusterStatus"] == "creating", (
        f"create_cache_cluster reported CacheClusterStatus={created['CacheClusterStatus']!r}, "
        f"not 'creating'"
    )

    if _poll(
        lambda: _describe_cluster(ec, cluster_id),
        lambda c: c is not None and c.get("CacheClusterStatus") == "available",
        timeout_s=_budget_s(ctx, 1200),
        interval_s=2,
    ) is None:
        if _budget_spent(ctx):
            raise TimeoutError(f"cache cluster {cluster_id} available: the run budget ended first; not graded")
        raise _never_ready(
            f"cache cluster {cluster_id} did not reach 'available' within the bounded wait",
        )

    endpoint = _cluster_endpoint(ctx, ec, cluster_id)
    if endpoint is _NODE_INFO_TIMEOUT:
        # Never a fidelity verdict: node info that has not populated yet says nothing about the
        # data plane, and on real AWS it is provisioning latency.
        raise _never_ready(
            f"cache cluster {cluster_id} reached 'available' but DescribeCacheClusters never "
            f"populated CacheNodes within the bounded wait",
        )
    host, port = endpoint
    if not host or not port:
        raise _dp_fail(
            f"cluster {cluster_id} is 'available' but advertises no connectable endpoint "
            f"(Address={host!r} Port={port!r}); without an address there is no data plane"
        )
    host, port = ctx.endpoint_host(host, port)

    # ---- 5. measure from both vantage points ---------------------------------------------
    sources: dict[str, dict] = {}
    outside = _probe_outside(ctx, host, port)
    if not outside.get("ok") and outside.get("errno") == errno.ECONNREFUSED and _budget_spent(ctx):
        raise TimeoutError(f"the runner-side RESP connect to {host}:{port}: the run budget ended first; not graded")
    if outside.get("ok"):
        sources["runner-outside-vpc"] = outside

    invpc = None
    if in_vpc or not sources:
        invpc = _invoke(ctx, lam, fn, {
            "op": "resp",
            "host": host,
            "port": port,
            "commands": [cmd for cmd, _, _ in _resp_plan("sim2real:invpc")],
        })
        if invpc.get("ok"):
            sources["lambda-in-vpc"] = invpc

    if not sources:
        detail = (
            f"cluster {cluster_id} is 'available' and advertises {host}:{port}. "
            f"in-VPC probe: {invpc!r}. runner-side probe: {outside!r}."
        )
        if in_vpc:
            # The instrument is PROVEN to be in the VPC ({why}), so a failure to reach the
            # endpoint is the endpoint's. This is the verdict the check exists to produce, and
            # it is the same on both targets — which is why there is no fork here.
            raise _dp_fail(
                f"the ElastiCache control plane provisioned a Redis node and advertised "
                f"{host}:{port}, but nothing there accepts a RESP connection from inside its "
                f"own VPC (executor proven in-VPC by {why}). An endpoint that cannot be "
                f"connected to is not a data plane. {detail}"
            )
        raise _no_executor(f"{why}. {detail}")

    # ---- 6. assert, on raw bytes, for every source that answered -------------------------
    for label, result in sorted(sources.items()):
        prefix = "sim2real:outside" if label == "runner-outside-vpc" else "sim2real:invpc"
        _assert_resp(label, prefix, result["replies"])


# Network deletes wait (bounded) for AWS-managed ENIs to leave and retry DependencyViolation:
# dependents delete asynchronously, and a swallowed DependencyViolation leaks the VPC.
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
        _time.sleep(3)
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
        _time.sleep(3)


def _net_enis(client, flt):
    from botocore.exceptions import ClientError as _ClientError

    if not flt:
        return []
    try:
        enis = client.describe_network_interfaces(Filters=flt)["NetworkInterfaces"]
    except _ClientError:
        return []  # a diagnostic only: the delete itself still reports its own failure
    return [f"{e['NetworkInterfaceId']}:{e.get('InterfaceType') or e.get('Description', '')[:40]}" for e in enis]


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
