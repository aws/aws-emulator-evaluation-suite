"""domain-association-verification-record-is-served-by-the-zone-name-servers."""
from __future__ import annotations

import base64
import io
import json
import secrets
import struct
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "domain-association-verification-record-is-served-by-the-zone-name-servers"
GROUP = "custom-domain-dns"
SERVICES = ["amplify"]

_SCENARIO = "amplify-custom-domain-dns"
_TYPE_CNAME = 5
_BASELINE_TAG = {"Key": "sim2real-infra-dns-baseline", "Value": "true"}

# Forwards one DNS message over TCP to the named server; it reports, never raises.
_FORWARDER = r'''
import base64
import socket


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
        server = event["server"]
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
    """A query for ``name`` with recursion not desired: (transaction id, message)."""
    qid = secrets.randbits(16)
    labels = b"".join(bytes([len(p)]) + p.encode("ascii") for p in name.rstrip(".").split("."))
    header = struct.pack(">HHHHHH", qid, 0x0000, 1, 0, 0, 0)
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
        if rtype == _TYPE_CNAME:
            data = _read_name(msg, off)[0]
        else:
            data = msg[off:off + rdlen].hex()
        answers.append({"name": owner, "type": rtype, "ttl": ttl, "data": data})
        off += rdlen
    return {"id": qid, "qr": bool(flags & 0x8000), "aa": bool(flags & 0x400),
            "rcode": flags & 0xF, "question": question, "answers": answers}


def _ask(ctx, lam, fn: str, server: str, name: str, qtype: int) -> dict:
    """One query sent from the function to ``server``; every query is logged, answered or not."""
    qid, query = _encode_query(name, qtype)
    reply = None
    try:
        out = lam.invoke(FunctionName=fn, Payload=json.dumps(
            {"query": base64.b64encode(query).decode(), "server": server}).encode())
        body = json.loads(out["Payload"].read())
        assert "FunctionError" not in out, f"the forwarder function failed: {body!r}"
        assert body["ok"], f"the forwarder could not exchange the query for {name!r}: {body!r}"
        reply = base64.b64decode(body["reply"])
    finally:
        ctx.dns_exchange(query, reply, vantage="function", service="amplify")
    decoded = _decode_reply(reply)
    assert decoded["id"] == qid, f"reply id {decoded['id']} does not match query id {qid}"
    return decoded


def _baseline_zone(r53) -> tuple[str, str]:
    """(zone id, apex with the trailing dot) of the public zone carrying the baseline tag."""
    for page in r53.get_paginator("list_hosted_zones").paginate():
        for zone in page["HostedZones"]:
            if zone["Config"].get("PrivateZone"):
                continue
            zone_id = zone["Id"].rsplit("/", 1)[-1]
            held = r53.list_tags_for_resource(
                ResourceType="hostedzone", ResourceId=zone_id)["ResourceTagSet"]["Tags"]
            if _BASELINE_TAG in held:
                return zone_id, zone["Name"]
    raise AssertionError(
        "no public hosted zone carries the DNS baseline tag, so the account has no delegated domain"
    )


def _clear_names(r53, zone_id: str, suffix: str) -> None:
    """Delete every record set at or under ``suffix``, the check's own label in the zone."""
    doomed = []
    for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id):
        for rrset in page["ResourceRecordSets"]:
            if rrset["Name"] == suffix or rrset["Name"].endswith("." + suffix):
                doomed.append({"Action": "DELETE", "ResourceRecordSet": rrset})
    if doomed:
        change = r53.change_resource_record_sets(
            HostedZoneId=zone_id, ChangeBatch={"Changes": doomed})["ChangeInfo"]["Id"]
        r53.get_waiter("resource_record_sets_changed").wait(
            Id=change, WaiterConfig={"Delay": 2, "MaxAttempts": 90})


def _drop_association(amplify, app_id: str, domain: str, budget_s: float = 240.0) -> None:
    """Delete the domain association and wait until it reads as gone."""
    try:
        amplify.delete_domain_association(appId=app_id, domainName=domain)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            amplify.get_domain_association(appId=app_id, domainName=domain)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        assert time.monotonic() < deadline, f"the domain association outlived {budget_s}s of deletion"
        time.sleep(2)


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


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:endpoint", "plane:data",
      "requires:dns-baseline")
def run(ctx) -> None:
    """A domain association under an account's Route 53 zone publishes its certificate verification
    record there, and every name server of the zone answers it as the CNAME to the validation target
    the association returned.

    Reference: https://docs.aws.amazon.com/amplify/latest/userguide/to-add-a-custom-domain-managed-by-a-third-party-dns-provider.html
    """
    amplify = ctx.client("amplify")
    r53 = ctx.client("route53")
    lam = ctx.client("lambda")

    zone_id, apex = _baseline_zone(r53)
    # A domain name is at most 64 characters, so the label under the delegated apex stays short.
    domain = f"{ctx.unique_name('s2r')}.{apex}".rstrip(".").lower()
    assert len(domain) <= 64, f"the delegated apex leaves no room for a label: {len(domain)} chars"
    own = domain + "."
    name_servers = r53.get_hosted_zone(Id=zone_id)["DelegationSet"]["NameServers"]

    app_id = _create_app(amplify, ctx.unique_name("sim2real-ampdns-app-"))["appId"]
    ctx.on_cleanup(_teardown(lambda: amplify.delete_app(appId=app_id), "NotFoundException"))
    branch = ctx.unique_name("dns")
    amplify.create_branch(appId=app_id, branchName=branch, tags={"sim2real": _SCENARIO})
    ctx.on_cleanup(_teardown(lambda: amplify.delete_branch(appId=app_id, branchName=branch),
                             "NotFoundException"))

    # Registered first so it runs last: whatever ends up under the check's label is removed.
    ctx.on_cleanup(lambda: _clear_names(r53, zone_id, own))
    amplify.create_domain_association(
        appId=app_id, domainName=domain,
        subDomainSettings=[{"prefix": "www", "branchName": branch}],
    )
    ctx.on_cleanup(lambda: _drop_association(amplify, app_id, domain))
    fn = _forwarder(ctx)

    deadline = time.monotonic() + _budget_s(ctx, 420)
    while True:
        assoc = amplify.get_domain_association(appId=app_id, domainName=domain)["domainAssociation"]
        if assoc.get("certificateVerificationDNSRecord"):
            break
        assert time.monotonic() < deadline, f"no verification record was returned: {assoc!r}"
        time.sleep(2)
    owner, rtype, target = assoc["certificateVerificationDNSRecord"].split()
    owner, target = owner.lower(), target.lower()

    server = name_servers[0]
    deadline = time.monotonic() + _budget_s(ctx, 240)
    while True:
        served = _ask(ctx, lam, fn, server, owner, _TYPE_CNAME)
        if served["rcode"] == 0 and served["answers"]:
            break
        assert time.monotonic() < deadline, f"the verification record was never served: {served!r}"
        time.sleep(2)
    assert rtype == "CNAME", f"the verification record is of type {rtype!r}, not CNAME"
    assert owner.endswith("." + own), f"the verification name {owner!r} is not under {own!r}"
    assert target.split(".")[0].startswith("_"), (
        f"the verification target {target!r} does not start with an underscore label"
    )
    for ns in name_servers:
        reply = served if ns == server else _ask(ctx, lam, fn, ns, owner, _TYPE_CNAME)
        assert reply["qr"] and reply["aa"] and reply["rcode"] == 0, (
            f"{ns!r} did not answer authoritatively with NOERROR: {reply!r}"
        )
        assert reply["question"] == [(owner, _TYPE_CNAME, 1)], (
            f"{ns!r} echoes the question {reply['question']!r}, expected {owner!r} IN CNAME"
        )
        got = [(a["name"], a["type"], a["data"]) for a in reply["answers"]]
        assert got == [(owner, _TYPE_CNAME, target)], (
            f"{ns!r} answered {got!r}, expected the single CNAME to {target!r}"
        )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
