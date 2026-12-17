"""http-api-default-endpoint-name-answers-ipv4-addresses-and-has-no-mx-answer."""
from __future__ import annotations

import base64
import io
import ipaddress
import json
import secrets
import struct
import time
import zipfile
from urllib.parse import urlsplit

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "http-api-default-endpoint-name-answers-ipv4-addresses-and-has-no-mx-answer"
GROUP = "http-api-default-endpoint-dns"
SERVICES = ["apigatewayv2"]

_SCENARIO = "apigw-default-endpoint-dns"
_TYPE_A = 1
_TYPE_CNAME = 5
_TYPE_MX = 15

_RELAY_SRC = r'''
import base64
import socket


def _resolver():
    with open("/etc/resolv.conf") as fh:
        for line in fh:
            parts = line.split()
            if len(parts) >= 2 and parts[0] == "nameserver":
                return parts[1]
    return None


def _take(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("closed after %d of %d bytes" % (len(buf), n))
        buf += chunk
    return buf


def handler(event, context):
    try:
        server = _resolver()
        if server is None:
            return {"ok": False, "error": "no nameserver in resolv.conf"}
        msg = base64.b64decode(event["query"])
        sock = socket.create_connection((server, 53), timeout=5)
        try:
            sock.settimeout(5)
            sock.sendall(len(msg).to_bytes(2, "big") + msg)
            size = int.from_bytes(_take(sock, 2), "big")
            reply = _take(sock, size)
        finally:
            sock.close()
        return {"ok": True, "reply": base64.b64encode(reply).decode()}
    except Exception as exc:
        return {"ok": False, "error": "%s: %s" % (type(exc).__name__, exc)}
'''

_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _zip(src: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", src)
    return buf.getvalue()


def _relay(ctx) -> str:
    """A function outside any VPC, its role holding only a trust policy; returns its name."""
    iam = ctx.client("iam")
    lam = ctx.client("lambda")

    role = ctx.unique_name("sim2real-agwdns-role-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_TRUST, Description="sim2real relay role",
        Tags=[{"Key": "sim2real", "Value": _SCENARIO}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-agwdns-fn-")
    # A new role is not assumable at once and no read says when it is, so first use retries.
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.12", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": _zip(_RELAY_SRC)}, Timeout=30, MemorySize=128,
                Tags={"sim2real": _SCENARIO},
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"] != "InvalidParameterValueException"
                    or "cannot be assumed" not in err["Message"] or attempt == 9):
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return fn


def _query(name: str, qtype: int) -> tuple[int, bytes]:
    """A recursive query for ``name``: (transaction id, message)."""
    qid = secrets.randbits(16)
    qname = b"".join(
        bytes([len(label)]) + label.encode("ascii") for label in name.rstrip(".").split(".")
    ) + b"\x00"
    return qid, struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0) + qname + struct.pack(">HH", qtype, 1)


def _name_at(msg: bytes, off: int) -> tuple[str, int]:
    """The name at ``off`` with compression pointers followed, and the offset after it."""
    labels, after, hops = [], None, 0
    while True:
        size = msg[off]
        if size & 0xC0 == 0xC0:
            if after is None:
                after = off + 2
            off = ((size & 0x3F) << 8) | msg[off + 1]
            hops += 1
            assert hops < 32, "a DNS name compression pointer loops"
            continue
        if size == 0:
            return ".".join(labels).lower() + ".", (off + 1 if after is None else after)
        labels.append(msg[off + 1:off + 1 + size].decode("latin-1"))
        off += 1 + size


def _section(msg: bytes, off: int, count: int) -> tuple[list[dict], int]:
    out = []
    for _ in range(count):
        owner, off = _name_at(msg, off)
        rtype, _cls, ttl, size = struct.unpack(">HHIH", msg[off:off + 10])
        off += 10
        data = None
        if rtype == _TYPE_A:
            data = ".".join(str(b) for b in msg[off:off + size])
        elif rtype == _TYPE_CNAME:
            data = _name_at(msg, off)[0]
        out.append({"name": owner, "type": rtype, "ttl": ttl, "data": data})
        off += size
    return out, off


def _parse(msg: bytes) -> dict:
    qid, flags, qd, an, _ns, _ar = struct.unpack(">HHHHHH", msg[:12])
    off = 12
    questions = []
    for _ in range(qd):
        owner, off = _name_at(msg, off)
        qtype, qclass = struct.unpack(">HH", msg[off:off + 4])
        off += 4
        questions.append((owner, qtype, qclass))
    answers, _ = _section(msg, off, an)
    return {"id": qid, "response": bool(flags & 0x8000), "rcode": flags & 0xF,
            "questions": questions, "answers": answers}


def _ask(ctx, lam, fn: str, name: str, qtype: int) -> dict:
    """One recursive query sent from the function; each is logged, answered or not."""
    qid, query = _query(name, qtype)
    reply = None
    try:
        resp = lam.invoke(FunctionName=fn, Payload=json.dumps(
            {"query": base64.b64encode(query).decode()}).encode())
        body = json.loads(resp["Payload"].read())
        assert "FunctionError" not in resp, f"the relay function failed to run: {body!r}"
        assert body["ok"], f"the relay could not exchange the query for {name!r}: {body['error']!r}"
        reply = base64.b64decode(body["reply"])
    finally:
        ctx.dns_exchange(query, reply, vantage="function", service="apigatewayv2")
    parsed = _parse(reply)
    assert parsed["id"] == qid, f"the reply id {parsed['id']} answers another query than {qid}"
    return parsed


def _poll(probe, done, what: str, budget_s: float = 120.0):
    deadline = time.monotonic() + budget_s
    while True:
        last = probe()
        if done(last):
            return last
        assert time.monotonic() < deadline, f"{what} within {budget_s}s; last answer {last!r}"
        time.sleep(2)


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """An HTTP API's default endpoint name is answered for an A query with IPv4 addresses
    and for an MX query with no mail exchanger record.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-custom-domain-names.html
    """
    agw = ctx.client("apigatewayv2")
    lam = ctx.client("lambda")

    fn = _relay(ctx)

    api = agw.create_api(
        Name=ctx.unique_name("sim2real-agwdns-api-"), ProtocolType="HTTP",
        Tags={"sim2real": _SCENARIO},
    )
    api_id = api["ApiId"]
    ctx.on_cleanup(_teardown(lambda: agw.delete_api(ApiId=api_id), "NotFoundException"))
    # The only route requires AWS_IAM and has no integration, so nothing is served unsigned.
    agw.create_route(ApiId=api_id, RouteKey="GET /ping", AuthorizationType="AWS_IAM")

    assert not (p := ctx.published_url_mismatch(
        api["ApiEndpoint"], labels=(api_id, "execute-api", ctx.region))), p
    host = urlsplit(api["ApiEndpoint"]).hostname
    assert host, f"the default endpoint {api['ApiEndpoint']!r} names no host"

    served = _poll(
        lambda: _ask(ctx, lam, fn, host, _TYPE_A),
        lambda ans: ans["rcode"] == 0 and any(a["type"] == _TYPE_A for a in ans["answers"]),
        f"no A answer for the default endpoint name {host!r}",
    )
    assert served["response"], f"the A reply is not flagged as a response: {served!r}"
    assert served["questions"] == [(host.lower() + ".", _TYPE_A, 1)], (
        f"the A question was not echoed: {served['questions']!r}"
    )
    addrs = [a["data"] for a in served["answers"] if a["type"] == _TYPE_A]
    assert addrs, f"the A answer holds no address: {served['answers']!r}"
    for addr in addrs:
        ip = ipaddress.ip_address(addr)
        assert ip.version == 4, (
            f"the default endpoint answered {addr!r}, not an IPv4 address"
        )
    owners = {host.lower() + "."} | {a["data"] for a in served["answers"] if a["type"] == _TYPE_CNAME}
    stray = [a["name"] for a in served["answers"] if a["type"] == _TYPE_A and a["name"] not in owners]
    assert stray == [], f"A answers carry owners outside the queried name's chain: {stray!r}"

    mx = _ask(ctx, lam, fn, host, _TYPE_MX)
    assert mx["rcode"] == 0, f"the MX query was answered rcode {mx['rcode']!r}, expected NOERROR"
    mx_records = [a for a in mx["answers"] if a["type"] == _TYPE_MX]
    assert mx_records == [], f"the default endpoint name has MX answers: {mx_records!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
