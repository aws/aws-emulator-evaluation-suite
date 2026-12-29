"""update-api-to-ipv4-withdraws-the-aaaa-records-of-a-dualstack-http-api-host."""
from __future__ import annotations

import base64
import io
import ipaddress
import json
import re
import socket
import struct
import time
import urllib.parse
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-api-to-ipv4-withdraws-the-aaaa-records-of-a-dualstack-http-api-host"
GROUP = "ip-address-type"
SERVICES = ["apigatewayv2"]

_TYPE_A = 1
_TYPE_NS = 2
_TYPE_SOA = 6
_TYPE_AAAA = 28

# Sends one DNS message over TCP to the named server, else the function's own resolver, and hands
# back the reply bytes; it reports a failure rather than raising.
_RELAY_SOURCE = '''
import base64
import socket
import struct


def _nameserver():
    with open("/etc/resolv.conf") as fh:
        for line in fh:
            parts = line.split()
            if len(parts) >= 2 and parts[0] == "nameserver":
                return parts[1]
    return None


def handler(event, context):
    server = event.get("server") or _nameserver()
    if server is None:
        return {"ok": False, "error": "resolv.conf lists no nameserver"}
    try:
        message = base64.b64decode(event["query"])
        with socket.create_connection((server, 53), timeout=5) as conn:
            conn.sendall(struct.pack(">H", len(message)) + message)
            data = b""
            while len(data) < 2 or len(data) < 2 + struct.unpack(">H", data[:2])[0]:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                data += chunk
        if len(data) < 2:
            return {"ok": False, "error": "the resolver closed the connection without a reply"}
        size = struct.unpack(">H", data[:2])[0]
        return {"ok": True, "reply": base64.b64encode(data[2:2 + size]).decode()}
    except Exception as exc:
        return {"ok": False, "error": type(exc).__name__ + ": " + str(exc)}
'''

_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 120.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent; raise if not."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group still present after {budget_s}s; {absent} clean reads")
            time.sleep(interval_s)


def _relay_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("relay.py", _RELAY_SOURCE)
    return buf.getvalue()


def _encode_query(qid: int, name: str, qtype: int, recurse: bool) -> bytes:
    """A DNS question for ``name`` of type ``qtype``, recursion desired only when ``recurse``."""
    labels = b"".join(bytes([len(p)]) + p.encode("ascii") for p in name.rstrip(".").split("."))
    return struct.pack(">HHHHHH", qid, 0x0100 if recurse else 0, 1, 0, 0, 0) + labels + b"\x00" + struct.pack(">HH", qtype, 1)


def _read_name(msg: bytes, off: int) -> tuple[str, int]:
    """The domain name at ``off``, following compression pointers, and the offset past it."""
    labels: list[str] = []
    end = None
    for _ in range(128):
        length = msg[off]
        if length & 0xC0 == 0xC0:
            if end is None:
                end = off + 2
            off = ((length & 0x3F) << 8) | msg[off + 1]
            continue
        if length == 0:
            return ".".join(labels).lower(), (off + 1 if end is None else end)
        labels.append(msg[off + 1:off + 1 + length].decode("ascii"))
        off += 1 + length
    raise AssertionError("a name in the DNS reply does not terminate")


def _decode_reply(msg: bytes) -> dict:
    """The reply's id, flags, RCODE and its answer and authority records."""
    qid, flags, qdcount, ancount, nscount, _ar = struct.unpack(">HHHHHH", msg[:12])
    off = 12
    for _ in range(qdcount):
        off = _read_name(msg, off)[1] + 4
    sections: dict[str, list] = {"answers": [], "authority": []}
    for section, count in (("answers", ancount), ("authority", nscount)):
        for _ in range(count):
            owner, off = _read_name(msg, off)
            rtype, _rclass, _ttl, rdlen = struct.unpack(">HHIH", msg[off:off + 10])
            off += 10
            rdata = _read_name(msg, off)[0] if rtype == _TYPE_NS else msg[off:off + rdlen]
            sections[section].append((rtype, rdata, owner))
            off += rdlen
    return {"id": qid, "qr": bool(flags & 0x8000), "aa": bool(flags & 0x0400),
            "rcode": flags & 0x000F, **sections}


def _ask(ctx, lam, fn: str, qid: int, name: str, qtype: int, server: str | None = None) -> dict:
    """Send one question through the relay to ``server`` (else its resolver), log it, decode it."""
    query = _encode_query(qid, name, qtype, recurse=server is None)
    reply = None
    event = {"query": base64.b64encode(query).decode()}
    if server is not None:
        event["server"] = server
    try:
        out = lam.invoke(FunctionName=fn, Payload=json.dumps(event).encode())
        body = json.loads(out["Payload"].read())
        assert "FunctionError" not in out, f"the relay function failed: {body!r}"
        assert body.get("ok") is True, f"the relay could not reach its resolver: {body!r}"
        reply = base64.b64decode(body["reply"])
    finally:
        ctx.dns_exchange(query, reply, vantage="function", service="apigatewayv2")
    decoded = _decode_reply(reply)
    assert decoded["id"] == qid and decoded["qr"], f"the reply does not answer the query: {decoded!r}"
    return decoded


def _addresses(decoded: dict, qtype: int) -> list:
    if qtype == _TYPE_A:
        return [ipaddress.IPv4Address(r) for t, r, _o in decoded["answers"] if t == _TYPE_A]
    return [ipaddress.IPv6Address(r) for t, r, _o in decoded["answers"] if t == _TYPE_AAAA]


def _authority_for(ctx, lam, fn: str, qid: int, host: str) -> str:
    """A name server of the zone holding ``host``: the SOA owner's NS set, read via the resolver."""
    soa = _ask(ctx, lam, fn, qid, host, _TYPE_SOA)
    owners = [o for t, _r, o in soa["answers"] + soa["authority"] if t == _TYPE_SOA]
    assert owners, f"an SOA query for the API host named no zone: rcode {soa['rcode']}"
    ns = _ask(ctx, lam, fn, qid + 1, owners[0], _TYPE_NS)
    servers = sorted(r for t, r, _o in ns["answers"] if t == _TYPE_NS)
    assert servers, f"the API host's zone listed no name servers: rcode {ns['rcode']}"
    return servers[0]


def _create_relay(lam, fn: str, role_arn: str) -> None:
    """Create the relay function, retrying while the new role is not yet assumable by Lambda."""
    delay = 2.0
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="relay.handler",
                Code={"ZipFile": _relay_zip()}, Timeout=20, MemorySize=128,
                Description="sim2real DNS relay", Tags={"sim2real": CHECK},
            )
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 1.5, 10.0)


def _poll_aaaa(ctx, lam, fn: str, qid: int, host: str, server: str, *, present: bool,
               budget_s: float) -> dict:
    """Ask ``server`` for AAAA until the answer holds AAAA records (``present``) or none, bounded."""
    deadline = time.monotonic() + budget_s
    reply = _ask(ctx, lam, fn, qid, host, _TYPE_AAAA, server)
    pause = 2.0
    while bool(_addresses(reply, _TYPE_AAAA)) != present:
        assert time.monotonic() < deadline, (
            f"after {budget_s}s the AAAA answer still held {_addresses(reply, _TYPE_AAAA)!r}"
        )
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)
        qid += 1
        reply = _ask(ctx, lam, fn, qid, host, _TYPE_AAAA, server)
    return reply


def _relay(ctx, iam, lam, logs) -> str:
    """Create the check's own DNS relay function and its trust-only role; return the function name."""
    role_name = ctx.unique_name("sim2real-v2-dnsrelay-")
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    role_shape = rf"arn:[^:]+:iam::{re.escape(ctx.account)}:role/{re.escape(role_name)}"
    assert re.fullmatch(role_shape, role_arn), f"CreateRole answered the ARN {role_arn!r}"
    fn = ctx.unique_name("sim2real-v2-dnsrelay-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _create_relay(lam, fn, role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return fn


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "dp:endpoint",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """UpdateApi from dualstack to ipv4 takes effect without a redeploy: the API's host stops
    answering AAAA while it keeps answering A, and GetApi reads the type back as ipv4.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-ip-address-type.html
    """
    agw = ctx.client("apigatewayv2")
    lam = ctx.client("lambda")
    fn = _relay(ctx, ctx.client("iam"), lam, ctx.client("logs"))

    created = agw.create_api(
        Name=ctx.unique_name("sim2real-v2-narrow-"), ProtocolType="HTTP",
        IpAddressType="dualstack", Tags={"sim2real": CHECK},
    )
    api_id = created["ApiId"]
    ctx.on_cleanup(_teardown(lambda: agw.delete_api(ApiId=api_id), "NotFoundException"))
    assert created.get("IpAddressType") == "dualstack", (
        f"CreateApi answered IpAddressType {created.get('IpAddressType')!r}"
    )
    assert re.fullmatch(r"[a-z0-9]{10}", api_id), f"CreateApi answered the id {api_id!r}"
    parts = urllib.parse.urlsplit(created["ApiEndpoint"])
    host_shape = rf"{re.escape(api_id)}\.execute-api\.{re.escape(ctx.region)}\.[a-z0-9.-]+"
    assert parts.scheme == "https" and parts.path == "" and re.fullmatch(host_shape, parts.netloc), (
        f"CreateApi answered ApiEndpoint {created['ApiEndpoint']!r}"
    )
    host = urllib.parse.urlparse(ctx.endpoint_url(created["ApiEndpoint"])).hostname

    # Asked of the zone's own servers without recursion, so no cached answer hides a change.
    server = _authority_for(ctx, lam, fn, 0x6100, host)
    before = _poll_aaaa(ctx, lam, fn, 0x6200, host, server, present=True, budget_s=120.0)
    assert before["aa"] and before["rcode"] == 0, (
        f"the dualstack host's AAAA answer had aa {before['aa']}, rcode {before['rcode']}"
    )
    assert all(a.is_global for a in _addresses(before, _TYPE_AAAA)), "the host answered non-global IPv6"

    agw.update_api(ApiId=api_id, IpAddressType="ipv4")
    read = agw.get_api(ApiId=api_id).get("IpAddressType")
    assert read == "ipv4", f"GetApi after UpdateApi read IpAddressType {read!r}"

    after = _poll_aaaa(ctx, lam, fn, 0x6300, host, server, present=False, budget_s=240.0)
    assert after["aa"] and after["rcode"] == 0, (
        f"the narrowed host's AAAA answer had aa {after['aa']}, rcode {after['rcode']}"
    )
    still_v4 = _ask(ctx, lam, fn, 0x6400, host, _TYPE_A, server)
    v4 = _addresses(still_v4, _TYPE_A)
    assert still_v4["aa"] and v4 and all(a.is_global for a in v4), (
        f"after narrowing to ipv4 the host answered A records {v4!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
