"""branch-default-domain-a-query-answers-the-hosting-addresses."""
from __future__ import annotations

import base64
import io
import ipaddress
import json
import secrets
import struct
import time
import urllib.request
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "branch-default-domain-a-query-answers-the-hosting-addresses"
GROUP = "default-domain-dns"
SERVICES = ["amplify"]

_SCENARIO = "amplify-default-domain-dns"
_TYPE_A, _TYPE_CNAME = 1, 5

# Forwards one DNS message over TCP to the function's own resolver; it reports, never raises.
_FORWARDER = r'''
import base64
import socket


def _resolver():
    with open("/etc/resolv.conf") as fh:
        for line in fh:
            fields = line.split()
            if len(fields) >= 2 and fields[0] == "nameserver":
                return fields[1]
    return None


def _exactly(sock, n):
    data = b""
    while len(data) < n:
        part = sock.recv(n - len(data))
        if not part:
            raise ConnectionError("peer closed after %d of %d bytes" % (len(data), n))
        data += part
    return data


def handler(event, context):
    try:
        server = _resolver()
        if server is None:
            return {"ok": False, "error": "resolv.conf names no nameserver"}
        message = base64.b64decode(event["query"])
        conn = socket.create_connection((server, 53), timeout=5)
        try:
            conn.settimeout(5)
            conn.sendall(len(message).to_bytes(2, "big") + message)
            length = int.from_bytes(_exactly(conn, 2), "big")
            reply = _exactly(conn, length)
        finally:
            conn.close()
        return {"ok": True, "reply": base64.b64encode(reply).decode()}
    except Exception as exc:
        return {"ok": False, "error": "%s: %s" % (type(exc).__name__, exc)}
'''

_LAMBDA_TRUST = json.dumps({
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


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 180.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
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
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _budget_s(ctx, seconds: float) -> float:
    left = ctx.time_left()
    return seconds if left is None else max(1.0, min(seconds, left - 60))


def _zip(files: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for path, text in files.items():
            zf.writestr(path, text)
    return buf.getvalue()


def _forwarder(ctx) -> str:
    """A function outside any VPC whose role carries only its trust policy; returns its name."""
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    role = ctx.unique_name("sim2real-amp-dns-role-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_LAMBDA_TRUST,
        Description="sim2real DNS forwarder", Tags=[{"Key": "sim2real", "Value": _SCENARIO}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-amp-dns-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    # A new role is not assumable at once and nothing reports when it is, so creation retries.
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.12", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": _zip({"index.py": _FORWARDER})}, Timeout=30, MemorySize=128,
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


def _encode_query(name: str, qtype: int) -> tuple[int, bytes]:
    """A recursion-desired query for ``name``: (transaction id, message)."""
    qid = secrets.randbits(16)
    labels = b"".join(bytes([len(p)]) + p.encode("ascii") for p in name.rstrip(".").split("."))
    header = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    return qid, header + labels + b"\x00" + struct.pack(">HH", qtype, 1)


def _read_name(msg: bytes, off: int) -> tuple[str, int]:
    """The name at ``off``, following compression pointers, and the offset just past it."""
    labels: list[str] = []
    resume, jumps = None, 0
    while True:
        length = msg[off]
        if length & 0xC0 == 0xC0:
            if resume is None:
                resume = off + 2
            off = ((length & 0x3F) << 8) | msg[off + 1]
            jumps += 1
            assert jumps < 32, "a compression pointer in the reply loops"
            continue
        if length == 0:
            return ".".join(labels).lower() + ".", off + 1 if resume is None else resume
        labels.append(msg[off + 1:off + 1 + length].decode("latin-1"))
        off += 1 + length


def _decode_reply(msg: bytes) -> dict:
    qid, flags, qdcount, ancount, _ns, _ar = struct.unpack(">HHHHHH", msg[:12])
    off = 12
    question = []
    for _ in range(qdcount):
        qname, off = _read_name(msg, off)
        question.append((qname,) + struct.unpack(">HH", msg[off:off + 4]))
        off += 4
    answers = []
    for _ in range(ancount):
        owner, off = _read_name(msg, off)
        rtype, _cls, ttl, rdlen = struct.unpack(">HHIH", msg[off:off + 10])
        off += 10
        if rtype == _TYPE_A:
            data = ".".join(str(b) for b in msg[off:off + rdlen])
        elif rtype == _TYPE_CNAME:
            data = _read_name(msg, off)[0]
        else:
            data = msg[off:off + rdlen].hex()
        answers.append({"name": owner, "type": rtype, "ttl": ttl, "data": data})
        off += rdlen
    return {"id": qid, "qr": bool(flags & 0x8000), "ra": bool(flags & 0x80),
            "rcode": flags & 0xF, "question": question, "answers": answers}


def _resolve(ctx, lam, fn: str, name: str) -> dict:
    """One A query sent from the function; every query is logged, answered or not."""
    qid, query = _encode_query(name, _TYPE_A)
    reply = None
    try:
        out = lam.invoke(FunctionName=fn, Payload=json.dumps(
            {"query": base64.b64encode(query).decode()}).encode())
        body = json.loads(out["Payload"].read())
        assert "FunctionError" not in out, f"the forwarder function failed: {body!r}"
        assert body["ok"], f"the forwarder could not exchange the query for {name!r}: {body!r}"
        reply = base64.b64decode(body["reply"])
    finally:
        ctx.dns_exchange(query, reply, vantage="function", service="amplify")
    decoded = _decode_reply(reply)
    assert decoded["id"] == qid, f"reply id {decoded['id']} does not match query id {qid}"
    return decoded


def _chain_addresses(reply: dict, name: str) -> tuple[list[str], list[str]]:
    """Follow the CNAME chain from ``name``: (names visited, A addresses of the last one)."""
    visited = [name]
    for _ in range(8):
        hop = [a["data"] for a in reply["answers"]
               if a["name"] == visited[-1] and a["type"] == _TYPE_CNAME]
        if not hop:
            break
        visited.append(hop[0])
    addrs = sorted(a["data"] for a in reply["answers"]
                   if a["name"] == visited[-1] and a["type"] == _TYPE_A)
    return visited, addrs


def _deploy(ctx, amplify, app_id: str, branch: str, marker: str) -> None:
    deployment = amplify.create_deployment(appId=app_id, branchName=branch)
    page = _zip({"index.html": f"<html><body>{marker}</body></html>"})
    url, headers = ctx.endpoint_route(deployment["zipUploadUrl"])
    put = urllib.request.Request(url, data=page, method="PUT", headers=headers)
    with urllib.request.urlopen(put, timeout=60) as resp:
        assert resp.status == 200, f"the zip upload answered {resp.status}"
    job_id = deployment["jobId"]
    amplify.start_deployment(appId=app_id, branchName=branch, jobId=job_id)
    deadline = time.monotonic() + _budget_s(ctx, 420)
    while True:
        status = amplify.get_job(appId=app_id, branchName=branch, jobId=job_id)["job"]["summary"]["status"]
        if status in ("SUCCEED", "FAILED", "CANCELLED"):
            break
        assert time.monotonic() < deadline, f"the deployment job was still {status!r}"
        time.sleep(2)
    assert status == "SUCCEED", f"the deployment job ended {status!r}"


def _create_app(amplify, name: str) -> dict:
    """CreateApp, retried with backoff while the request rate is throttled."""
    for attempt in range(8):
        try:
            return amplify.create_app(name=name, platform="WEB", tags={"sim2real": _SCENARIO})["app"]
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"] != "BadRequestException" or "Rate exceeded" not in err["Message"]
                    or attempt == 7):
                raise
            time.sleep(min(2 ** attempt, 30))
    raise AssertionError("unreachable")


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A deployed branch's default domain <branch>.<defaultDomain> is resolved by public DNS to
    the hosting addresses, reached through the CNAME chain the answer carries.

    Reference: https://docs.aws.amazon.com/amplify/latest/userguide/custom-domains.html
    """
    amplify = ctx.client("amplify")
    lam = ctx.client("lambda")

    app = _create_app(amplify, ctx.unique_name("sim2real-amp-dns-app-"))
    app_id = app["appId"]
    ctx.on_cleanup(_teardown(lambda: amplify.delete_app(appId=app_id), "NotFoundException"))

    branch = ctx.unique_name("dns")
    # Basic auth with a per-run secret keeps the hosted branch closed to anyone but this check.
    secret = base64.b64encode(f"sim2real:{secrets.token_urlsafe(24)}".encode()).decode()
    amplify.create_branch(appId=app_id, branchName=branch, stage="PRODUCTION",
                          enableBasicAuth=True, basicAuthCredentials=secret,
                          tags={"sim2real": _SCENARIO})
    ctx.on_cleanup(_teardown(lambda: amplify.delete_branch(appId=app_id, branchName=branch),
                             "NotFoundException"))
    _deploy(ctx, amplify, app_id, branch, ctx.unique_name("sim2real-page-"))

    fn = _forwarder(ctx)
    host = f"{branch}.{app['defaultDomain']}.".lower()

    deadline = time.monotonic() + _budget_s(ctx, 240)
    while True:
        reply = _resolve(ctx, lam, fn, host)
        if reply["rcode"] == 0 and _chain_addresses(reply, host)[1]:
            break
        assert time.monotonic() < deadline, f"the branch domain never resolved: {reply!r}"
        time.sleep(2)

    assert reply["qr"] and reply["ra"], f"the reply is not a recursive response: {reply!r}"
    assert reply["question"] == [(host, _TYPE_A, 1)], (
        f"the reply echoes the question {reply['question']!r}, expected {host!r} IN A"
    )
    chain, addrs = _chain_addresses(reply, host)
    owners = {a["name"] for a in reply["answers"]}
    assert owners <= set(chain), (
        f"answers carry owners {sorted(owners)!r} outside the chain {chain!r} from the branch domain"
    )
    bad = [a for a in addrs if not ipaddress.ip_address(a).is_global]
    assert not bad, f"the branch domain resolved to non-public addresses {bad!r} among {addrs!r}"
    assert len(addrs) == len(set(addrs)), f"the answer repeats an address: {addrs!r}"
    assert all(a["ttl"] > 0 for a in reply["answers"]), (
        f"an answer carries a zero TTL: {reply['answers']!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
