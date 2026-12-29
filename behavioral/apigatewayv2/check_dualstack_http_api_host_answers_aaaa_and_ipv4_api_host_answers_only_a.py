"""dualstack-http-api-host-answers-aaaa-and-ipv4-api-host-answers-only-a."""
from __future__ import annotations

import base64
import http.client
import io
import ipaddress
import json
import re
import socket
import ssl
import struct
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dualstack-http-api-host-answers-aaaa-and-ipv4-api-host-answers-only-a"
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


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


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


def _get(url: str, verify):
    """(status, body) of an unsigned GET, or None while the stage gives no answer."""
    try:
        with urllib.request.urlopen(url, timeout=15, context=_ssl_context(verify)) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode("utf-8", "replace")
    except (urllib.error.URLError, OSError, http.client.HTTPException):
        return None


def _create_relay(lam, fn: str, role_arn: str) -> str:
    """Create the relay function, retrying while the new role is not yet assumable by Lambda."""
    delay = 2.0
    for attempt in range(10):
        try:
            return lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="relay.handler",
                Code={"ZipFile": _relay_zip()}, Timeout=20, MemorySize=128,
                Description="sim2real DNS relay", Tags={"sim2real": CHECK},
            )["FunctionArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 1.5, 10.0)


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "concern:representation", "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """A dualstack HTTP API's host answers AAAA as well as A, also after UpdateApi switches an IPv4
    API without a redeploy, while a default (ipv4) API's host answers A and no AAAA record.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-ip-address-type.html
    """
    agw = ctx.client("apigatewayv2")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")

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
    fn_arn = _create_relay(lam, fn, role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    fn_shape = (rf"arn:[^:]+:lambda:{re.escape(ctx.region)}:{re.escape(ctx.account)}"
                rf":function:{re.escape(fn)}")
    assert re.fullmatch(fn_shape, fn_arn), f"CreateFunction answered the ARN {fn_arn!r}"
    lam.get_waiter("function_active_v2").wait(FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    def http_api(label: str, **extra) -> str:
        api_id = agw.create_api(
            Name=ctx.unique_name(f"sim2real-v2-{label}-"), ProtocolType="HTTP",
            Tags={"sim2real": CHECK}, **extra,
        )["ApiId"]
        ctx.on_cleanup(_teardown(lambda: agw.delete_api(ApiId=api_id), "NotFoundException"))
        assert re.fullmatch(r"[a-z0-9]{10}", api_id), f"CreateApi answered the id {api_id!r}"
        # No invoke permission is granted: the IAM authorizer answers before any integration.
        integ = agw.create_integration(
            ApiId=api_id, IntegrationType="AWS_PROXY", IntegrationUri=fn_arn,
            PayloadFormatVersion="2.0",
        )["IntegrationId"]
        assert re.fullmatch(r"[a-z0-9]{7}", integ), f"CreateIntegration answered the id {integ!r}"
        agw.create_route(
            ApiId=api_id, RouteKey="$default", AuthorizationType="AWS_IAM",
            Target=f"integrations/{integ}",
        )
        agw.create_stage(ApiId=api_id, StageName="$default", AutoDeploy=True)
        return api_id

    dual_id = http_api("dual", IpAddressType="dualstack")
    plain_id = http_api("plain")
    switched_id = http_api("switched", IpAddressType="ipv4")
    agw.update_api(ApiId=switched_id, IpAddressType="dualstack")

    apis = {k: agw.get_api(ApiId=v) for k, v in
            (("dual", dual_id), ("plain", plain_id), ("switched", switched_id))}
    types = {k: a.get("IpAddressType") for k, a in apis.items()}
    assert types == {"dual": "dualstack", "plain": "ipv4", "switched": "dualstack"}, (
        f"GetApi IpAddressType per API was {types!r}"
    )
    assert len({dual_id, plain_id, switched_id}) == 3, "two of the three APIs share an id"
    for key, api in apis.items():
        parts = urllib.parse.urlsplit(api["ApiEndpoint"])
        host_shape = rf"{re.escape(api['ApiId'])}\.execute-api\.{re.escape(ctx.region)}\.[a-z0-9.-]+"
        assert parts.scheme == "https" and parts.path == "" and re.fullmatch(host_shape, parts.netloc), (
            f"GetApi for the {key} API answered ApiEndpoint {api['ApiEndpoint']!r}"
        )

    # Every stage serves over IPv4 and refuses an unsigned request to its IAM-authorized route.
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + max(30.0, min(180.0, left - 240.0))
    for key, api in apis.items():
        url = ctx.stage_url(api["ApiEndpoint"], "$default") + "/whoami"
        answer = _get(url, ctx.http_verify)
        while answer is None or answer[0] == 404:
            assert time.monotonic() < deadline, f"the {key} API stage never served: last {answer!r}"
            time.sleep(2)
            answer = _get(url, ctx.http_verify)
        assert answer[0] == 403 and json.loads(answer[1]) == {"message": "Forbidden"}, (
            f"an unsigned GET on the {key} API answered {answer!r}, expected 403 Forbidden"
        )

    hosts = {k: urllib.parse.urlparse(ctx.endpoint_url(a["ApiEndpoint"])).hostname for k, a in apis.items()}
    qid = 0x5A00
    # Asked of the zone's own servers without recursion, so no cached negative answer hides a record.
    for key in ("dual", "switched"):
        qid += 0x40
        server = _authority_for(ctx, lam, fn, qid, hosts[key])
        a_reply = _ask(ctx, lam, fn, qid + 2, hosts[key], _TYPE_A, server)
        assert a_reply["aa"] and _addresses(a_reply, _TYPE_A), (
            f"the {key} API host answered no authoritative A record: rcode {a_reply['rcode']}"
        )
        aaaa_deadline = time.monotonic() + 120.0
        aaaa_id = qid + 3
        aaaa = _ask(ctx, lam, fn, aaaa_id, hosts[key], _TYPE_AAAA, server)
        pause = 2.0
        while not _addresses(aaaa, _TYPE_AAAA) and time.monotonic() < aaaa_deadline:
            time.sleep(pause)
            pause = min(pause * 1.5, 10.0)
            aaaa_id += 1
            aaaa = _ask(ctx, lam, fn, aaaa_id, hosts[key], _TYPE_AAAA, server)
        v6 = _addresses(aaaa, _TYPE_AAAA)
        assert aaaa["aa"] and aaaa["rcode"] == 0 and v6, (
            f"the {key} dualstack API host answered no AAAA record: aa {aaaa['aa']}, rcode {aaaa['rcode']}"
        )
        assert all(a.is_global for a in v6), f"the {key} API host answered non-global IPv6 {v6!r}"

    # Read after both dualstack twins published AAAA, so its absence is not a publication delay.
    qid += 0x40
    server = _authority_for(ctx, lam, fn, qid, hosts["plain"])
    plain_a = _ask(ctx, lam, fn, qid + 2, hosts["plain"], _TYPE_A, server)
    plain_v4 = _addresses(plain_a, _TYPE_A)
    assert plain_a["aa"] and plain_v4 and all(a.is_global for a in plain_v4), (
        f"the ipv4 API host answered A records {plain_v4!r}"
    )
    plain_aaaa = _ask(ctx, lam, fn, qid + 3, hosts["plain"], _TYPE_AAAA, server)
    assert plain_aaaa["aa"] and plain_aaaa["rcode"] == 0, (
        f"AAAA for the ipv4 API host answered aa {plain_aaaa['aa']}, rcode {plain_aaaa['rcode']}"
    )
    assert _addresses(plain_aaaa, _TYPE_AAAA) == [], (
        f"the ipv4 API host answered AAAA records {_addresses(plain_aaaa, _TYPE_AAAA)!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
