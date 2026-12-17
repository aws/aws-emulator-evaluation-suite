"""public-domain-ipv4-endpoint-answers-a-records-and-aaaa-rejected-with-nodata."""
from __future__ import annotations

import base64
import io
import ipaddress
import json
import secrets
import ssl
import struct
import time
import urllib.error
import urllib.request
import zipfile

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import EnvProvider, SharedCredentialProvider
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "public-domain-ipv4-endpoint-answers-a-records-and-aaaa-rejected-with-nodata"
GROUP = "endpoint-dns"
SERVICES = ["opensearch"]

_TAG = "os-public-endpoint-dns"
_ENGINE = "OpenSearch_2.19"
_TYPE_A, _TYPE_CNAME, _TYPE_SOA, _TYPE_AAAA = 1, 5, 6, 28

# A stub that forwards one DNS message over TCP to the resolver in its own resolv.conf and
# hands back the reply bytes or the error text; it decides nothing.
_STUB = r'''
import base64
import socket


def _resolver():
    with open("/etc/resolv.conf") as conf:
        for line in conf:
            fields = line.split()
            if len(fields) >= 2 and fields[0] == "nameserver":
                return fields[1]
    return None


def _exactly(conn, size):
    data = b""
    while len(data) < size:
        part = conn.recv(size - len(data))
        if not part:
            raise ConnectionError("peer closed after %d of %d bytes" % (len(data), size))
        data += part
    return data


def handler(event, context):
    try:
        server = _resolver()
        if server is None:
            return {"ok": False, "error": "resolv.conf names no nameserver"}
        message = base64.b64decode(event["message"])
        with socket.create_connection((server, 53), timeout=5) as conn:
            conn.settimeout(5)
            conn.sendall(len(message).to_bytes(2, "big") + message)
            length = int.from_bytes(_exactly(conn, 2), "big")
            answer = _exactly(conn, length)
        return {"ok": True, "reply": base64.b64encode(answer).decode()}
    except Exception as exc:
        return {"ok": False, "error": "%s: %s" % (type(exc).__name__, exc)}
'''

_LAMBDA_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that tolerates only the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, budget_s: float = 30.0) -> None:
    """Delete ``name`` until ``reads`` consecutive reads find it absent; raise past the budget."""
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
            assert time.monotonic() < deadline, f"log group {name!r} kept reappearing"
            time.sleep(2)


def _budget(ctx, want_s: float) -> float:
    """``want_s``, cut to the time left less room for teardown, at least half the time left."""
    left = ctx.time_left()
    return want_s if left is None else max(1.0, min(want_s, max(left - 120.0, left / 2)))



def _stub_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _STUB)
    return buf.getvalue()


def _make_vantage(ctx) -> str:
    """A function outside any VPC, its role holding only the trust policy; returns its name."""
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")

    role = ctx.unique_name("sim2real-osdns-role-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_LAMBDA_TRUST,
        Description="sim2real DNS stub role", Tags=[{"Key": "sim2real", "Value": _TAG}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-osdns-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    # A fresh role is not assumable at once and nothing reports when it becomes so.
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": _stub_zip()}, Timeout=20, MemorySize=128,
                Tags={"sim2real": _TAG},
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


def _create_domain(ctx, osc) -> str:
    """A one-node public dual-stack domain whose policy lets only this account read it."""
    name = ctx.unique_name("sim2real-osdns-")[:28].rstrip("-")
    arn = f"arn:aws:es:{ctx.region}:{ctx.account}:domain/{name}"
    policy = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "es:ESHttpGet",
            "Resource": f"{arn}/*",
        }],
    })
    ctx.on_cleanup(_teardown(lambda: osc.delete_domain(DomainName=name),
                             "ResourceNotFoundException"))
    for attempt in range(8):
        try:
            osc.create_domain(
                DomainName=name,
                EngineVersion=_ENGINE,
                ClusterConfig={"InstanceType": "t3.small.search", "InstanceCount": 1,
                               "DedicatedMasterEnabled": False, "ZoneAwarenessEnabled": False},
                EBSOptions={"EBSEnabled": True, "VolumeType": "gp3", "VolumeSize": 10},
                IPAddressType="dualstack",
                DomainEndpointOptions={"EnforceHTTPS": True},
                AccessPolicies=policy,
                TagList=[{"Key": "sim2real", "Value": _TAG}],
            )
            return name
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ThrottlingException" or attempt == 7:
                raise
            time.sleep(min(5 * 2 ** attempt, 60))
    raise AssertionError("unreachable")


def _wait_endpoints(ctx, osc, name: str) -> dict:
    """Poll DescribeDomain, backing off from 2 s, until both endpoints are published and idle."""
    budget = _budget(ctx, 1500.0)
    deadline = time.monotonic() + budget
    pause = 2.0
    while True:
        status = osc.describe_domain(DomainName=name)["DomainStatus"]
        if status.get("Endpoint") and status.get("EndpointV2") and status["Processing"] is False:
            return status
        now = time.monotonic()
        if now >= deadline and budget < 1500.0:
            raise TimeoutError("domain endpoints: the run budget ended first; not graded")
        assert now < deadline, (
            f"domain never published both endpoints within {budget:.0f}s: "
            f"Processing={status.get('Processing')!r}, "
            f"Endpoint set={bool(status.get('Endpoint'))}, "
            f"EndpointV2 set={bool(status.get('EndpointV2'))}"
        )
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _encode(name: str, qtype: int) -> tuple[int, bytes]:
    """A recursion-desired query for ``name``/``qtype``: (id, message)."""
    qid = secrets.randbits(16)
    labels = b"".join(bytes([len(p)]) + p.encode("ascii") for p in name.rstrip(".").split("."))
    header = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    return qid, header + labels + b"\x00" + struct.pack(">HH", qtype, 1)


def _read_name(msg: bytes, pos: int) -> tuple[str, int]:
    """The name at ``pos``, compression pointers followed, and the offset just past it."""
    parts: list[str] = []
    resume = None
    jumps = 0
    while True:
        length = msg[pos]
        if length & 0xC0 == 0xC0:
            if resume is None:
                resume = pos + 2
            pos = ((length & 0x3F) << 8) | msg[pos + 1]
            jumps += 1
            assert jumps < 40, "a compression pointer loop in the reply"
            continue
        if length == 0:
            return ".".join(parts).lower() + ".", (pos + 1 if resume is None else resume)
        parts.append(msg[pos + 1:pos + 1 + length].decode("latin-1"))
        pos += 1 + length


def _section(msg: bytes, pos: int, count: int) -> tuple[list[dict], int]:
    rows = []
    for _ in range(count):
        owner, pos = _read_name(msg, pos)
        rtype, _rclass, ttl, size = struct.unpack(">HHIH", msg[pos:pos + 10])
        pos += 10
        rdata = msg[pos:pos + size]
        if rtype == _TYPE_A:
            value = str(ipaddress.IPv4Address(rdata))
        elif rtype == _TYPE_AAAA:
            value = str(ipaddress.IPv6Address(rdata))
        elif rtype == _TYPE_CNAME:
            value = _read_name(msg, pos)[0]
        else:
            value = None
        rows.append({"owner": owner, "type": rtype, "ttl": ttl, "value": value})
        pos += size
    return rows, pos


def _decode(msg: bytes) -> dict:
    qid, flags, qdcount, ancount, nscount, _ar = struct.unpack(">HHHHHH", msg[:12])
    pos = 12
    question = []
    for _ in range(qdcount):
        qname, pos = _read_name(msg, pos)
        qtype, qclass = struct.unpack(">HH", msg[pos:pos + 4])
        pos += 4
        question.append((qname, qtype, qclass))
    answer, pos = _section(msg, pos, ancount)
    authority, _ = _section(msg, pos, nscount)
    return {"id": qid, "qr": bool(flags & 0x8000), "rcode": flags & 0xF,
            "question": question, "answer": answer, "authority": authority}


def _resolve(ctx, lam, fn: str, name: str, qtype: int) -> dict:
    """Send one query from the function's resolver; the exchange is logged answered or not."""
    qid, query = _encode(name, qtype)
    reply = None
    try:
        out = lam.invoke(FunctionName=fn, Payload=json.dumps(
            {"message": base64.b64encode(query).decode()}).encode())
        body = json.loads(out["Payload"].read())
        assert "FunctionError" not in out, f"the DNS stub raised: {body!r}"
        assert body["ok"], f"the DNS stub got no reply for {name!r}: {body['error']!r}"
        reply = base64.b64decode(body["reply"])
    finally:
        ctx.dns_exchange(query, reply, vantage="function", service="opensearch")
    decoded = _decode(reply)
    assert decoded["id"] == qid, f"reply id {decoded['id']} does not match query id {qid}"
    assert decoded["qr"], f"the reply is not flagged as a response: {decoded!r}"
    assert decoded["question"] == [(name.lower().rstrip(".") + ".", qtype, 1)], (
        f"the reply echoes another question: {decoded['question']!r}"
    )
    return decoded


def _chain_end(decoded: dict, name: str) -> str:
    """The owner name reached from ``name`` by following the answer's CNAME records."""
    current = name.lower().rstrip(".") + "."
    aliases = {r["owner"]: r["value"] for r in decoded["answer"] if r["type"] == _TYPE_CNAME}
    for _ in range(len(aliases) + 1):
        if current not in aliases:
            return current
        current = aliases[current]
    raise AssertionError(f"the CNAME records loop: {aliases!r}")


def _until_answered(ctx, lam, fn: str, name: str, qtype: int) -> dict:
    """Poll the resolver until ``qtype`` records answer ``name``; the name is fresh to it."""
    budget = _budget(ctx, 300.0)
    deadline = time.monotonic() + budget
    while True:
        decoded = _resolve(ctx, lam, fn, name, qtype)
        if decoded["rcode"] == 0 and any(r["type"] == qtype for r in decoded["answer"]):
            return decoded
        now = time.monotonic()
        if now >= deadline and budget < 300.0:
            raise TimeoutError(f"type {qtype} answer: the run budget ended first; not graded")
        assert now < deadline, (
            f"no type {qtype} answer for the published endpoint within {budget:.0f}s; "
            f"last rcode {decoded['rcode']!r}, answer {decoded['answer']!r}"
        )
        time.sleep(2)


def _credentials(ctx):
    """The run's own keys, read from the tool environment the context provides."""
    env = ctx.subprocess_env()
    found = EnvProvider(environ=env).load()
    if found is None and env.get("AWS_SHARED_CREDENTIALS_FILE"):
        found = SharedCredentialProvider(creds_filename=env["AWS_SHARED_CREDENTIALS_FILE"],
                                         profile_name=env.get("AWS_PROFILE", "default")).load()
    assert found is not None, "the tool environment carries no signing keys"
    return found.get_frozen_credentials()


def _tls(ctx) -> ssl.SSLContext:
    """A context verifying the target with the trust the runner names for it."""
    verify = ctx.http_verify
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _signed_get(ctx, url: str) -> tuple[int, dict]:
    """A SigV4 ('es') GET of ``url`` with the credentials the check's clients sign with."""
    creds = _credentials(ctx)
    request = AWSRequest(method="GET", url=url)
    SigV4Auth(creds, "es", ctx.region).add_auth(request)
    tls = _tls(ctx)
    try:
        with urllib.request.urlopen(
            urllib.request.Request(url, headers=dict(request.headers)), timeout=30, context=tls,
        ) as resp:
            return resp.status, json.loads(resp.read().decode() or "{}")
    except urllib.error.HTTPError as exc:
        text = exc.read().decode(errors="replace")
        try:
            return exc.code, json.loads(text)
        except ValueError:
            return exc.code, {"raw": text}


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A public dual-stack domain's Endpoint resolves to IPv4 only, EndpointV2 to IPv6.

    AAAA for Endpoint is NODATA with the zone's SOA, and the domain serves its owner's signed read.

    Reference: https://docs.aws.amazon.com/opensearch-service/latest/developerguide/vpc.html
    Reference: https://docs.aws.amazon.com/opensearch-service/latest/APIReference/API_DomainStatus.html
    """
    osc = ctx.client("opensearch")
    lam = ctx.client("lambda")

    fn = _make_vantage(ctx)
    domain = _create_domain(ctx, osc)
    status = _wait_endpoints(ctx, osc, domain)
    v4_name = status["Endpoint"]
    v2_name = status["EndpointV2"]
    mismatch = ctx.published_url_mismatch(f"https://{v4_name}", labels=(ctx.region, "es"))  # tls: the URL only carries the host to the host-form grader; nothing connects
    assert mismatch is None, f"the endpoint {v4_name!r} is wrong: {mismatch}"
    mismatch = ctx.published_url_mismatch(f"https://{v2_name}", labels=("aos", ctx.region, "on", "aws"))  # tls: the URL only carries the host to the host-form grader; nothing connects
    assert mismatch is None, f"the version 2 endpoint {v2_name!r} is wrong: {mismatch}"
    assert v2_name != v4_name, "EndpointV2 repeats Endpoint"

    a_reply = _until_answered(ctx, lam, fn, v4_name, _TYPE_A)
    v4_end = _chain_end(a_reply, v4_name)
    v4_addrs = [r["value"] for r in a_reply["answer"] if r["type"] == _TYPE_A]
    assert all(r["owner"] == v4_end for r in a_reply["answer"] if r["type"] == _TYPE_A), (
        f"an A record is owned by a name off the CNAME chain: {a_reply['answer']!r}"
    )
    assert v4_addrs, f"the public endpoint's A answer holds no address: {a_reply['answer']!r}"

    aaaa_reply = _resolve(ctx, lam, fn, v4_name, _TYPE_AAAA)
    assert aaaa_reply["rcode"] == 0, (
        f"AAAA for the IPv4 endpoint was answered rcode {aaaa_reply['rcode']!r}, not NOERROR"
    )
    v6_on_v4 = [r["value"] for r in aaaa_reply["answer"] if r["type"] == _TYPE_AAAA]
    assert v6_on_v4 == [], f"the IPv4-only endpoint answered AAAA records {v6_on_v4!r}"
    soa = [r for r in aaaa_reply["authority"] if r["type"] == _TYPE_SOA]
    assert len(soa) == 1, f"the NODATA reply carries {len(soa)} SOA records: {aaaa_reply!r}"

    v6_reply = _until_answered(ctx, lam, fn, v2_name, _TYPE_AAAA)
    v2_end = _chain_end(v6_reply, v2_name)
    v6_addrs = [r["value"] for r in v6_reply["answer"] if r["type"] == _TYPE_AAAA]
    assert all(r["owner"] == v2_end for r in v6_reply["answer"] if r["type"] == _TYPE_AAAA), (
        f"an AAAA record is owned by a name off the CNAME chain: {v6_reply['answer']!r}"
    )
    assert v6_addrs, f"EndpointV2's AAAA answer holds no address: {v6_reply['answer']!r}"

    # The access policy can lag the domain becoming idle; a signed read polls past that 403.
    base = ctx.endpoint_url(v4_name)
    budget = _budget(ctx, 300.0)
    deadline = time.monotonic() + budget
    while True:
        code, info = _signed_get(ctx, f"{base}/")
        if code != 403:
            break
        now = time.monotonic()
        if now >= deadline and budget < 300.0:
            raise TimeoutError("signed GET still refused: the run budget ended first; not graded")
        assert now < deadline, (
            f"signed GET still refused after {budget:.0f}s: {info!r}"
        )
        time.sleep(2)
    assert code == 200, f"signed GET of the domain root returned HTTP {code}: {info!r}"
    version = info.get("version", {})
    assert version.get("distribution") == "opensearch", f"root reports version {version!r}"
    assert version.get("number", "").startswith(_ENGINE.split("_", 1)[1] + "."), (
        f"root reports engine {version.get('number')!r}, the domain was created as {_ENGINE!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
