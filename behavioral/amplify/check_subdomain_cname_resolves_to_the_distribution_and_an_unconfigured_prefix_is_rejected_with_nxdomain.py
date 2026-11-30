"""subdomain-cname-resolves-to-the-distribution-and-an-unconfigured-prefix-is-rejected-with-nxdomain."""
from __future__ import annotations

import base64
import io
import ipaddress
import json
import secrets
import struct
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "subdomain-cname-resolves-to-the-distribution-and-an-unconfigured-prefix-is-rejected-with-nxdomain"
GROUP = "custom-domain-dns"
SERVICES = ["amplify"]

_SCENARIO = "amplify-custom-domain-dns"
_TYPE_A, _TYPE_CNAME, _TYPE_SOA = 1, 5, 6
_BASELINE_TAG = {"Key": "sim2real-infra-dns-baseline", "Value": "true"}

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
    qid, flags, qdcount, ancount, nscount, _ar = struct.unpack(">HHHHHH", msg[:12])
    off = 12
    question = []
    for _ in range(qdcount):
        qname, off = _read_name(msg, off)
        question.append((qname,) + struct.unpack(">HH", msg[off:off + 4]))
        off += 4
    records = []
    for _ in range(ancount + nscount):
        owner, off = _read_name(msg, off)
        rtype, _cls, ttl, rdlen = struct.unpack(">HHIH", msg[off:off + 10])
        off += 10
        if rtype == _TYPE_A:
            data = ".".join(str(b) for b in msg[off:off + rdlen])
        elif rtype == _TYPE_CNAME:
            data = _read_name(msg, off)[0]
        else:
            data = msg[off:off + rdlen].hex()
        records.append({"name": owner, "type": rtype, "ttl": ttl, "data": data})
        off += rdlen
    return {"id": qid, "qr": bool(flags & 0x8000), "ra": bool(flags & 0x80),
            "rcode": flags & 0xF, "question": question, "answers": records[:ancount],
            "authority": records[ancount:]}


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


@tags("axis:rejection", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data", "requires:dns-baseline")
def run(ctx) -> None:
    """A subdomain CNAME a domain association publishes resolves through public DNS to the
    public addresses of the target the association returned, while a prefix the association does not configure
    is answered NXDOMAIN with the zone's SOA.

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
        record = assoc["subDomains"][0].get("dnsRecord") if assoc.get("subDomains") else None
        if record:
            break
        assert time.monotonic() < deadline, f"no subdomain record was returned: {assoc!r}"
        time.sleep(2)
    prefix, rtype, target = record.split()
    target = target.lower().rstrip(".") + "."
    host = f"{prefix}.{own}"
    assert (prefix, rtype) == ("www", "CNAME"), f"the subdomain record is {record!r}"

    deadline = time.monotonic() + _budget_s(ctx, 300)
    while True:
        reply = _resolve(ctx, lam, fn, host)
        if reply["rcode"] == 0 and _chain_addresses(reply, host)[1]:
            break
        assert time.monotonic() < deadline, f"{host!r} never resolved to addresses: {reply!r}"
        time.sleep(2)
    assert reply["qr"] and reply["ra"], f"the reply is not a recursive response: {reply!r}"
    chain, addrs = _chain_addresses(reply, host)
    assert chain[:2] == [host, target], (
        f"the answer chain from {host!r} is {chain!r}, expected it to start with the CNAME to {target!r}"
    )
    bad = [a for a in addrs if not ipaddress.ip_address(a).is_global]
    assert not bad, f"{target!r} resolved to non-public addresses {bad!r} among {addrs!r}"

    absent = f"api.{own}"
    missing = _resolve(ctx, lam, fn, absent)
    assert missing["rcode"] == 3, f"the unconfigured prefix was answered rcode {missing['rcode']!r}"
    assert missing["answers"] == [], f"the unconfigured prefix has answers: {missing['answers']!r}"
    soa = [r["name"] for r in missing["authority"] if r["type"] == _TYPE_SOA]
    assert soa == [apex.lower()], f"the NXDOMAIN carries SOA owners {soa!r}, expected the zone apex"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
