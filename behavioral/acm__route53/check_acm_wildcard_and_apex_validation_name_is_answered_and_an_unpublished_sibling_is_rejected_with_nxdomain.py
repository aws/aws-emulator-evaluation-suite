"""acm-wildcard-and-apex-validation-name-is-answered-and-an-unpublished-sibling-is-rejected-with-nxdomain."""
from __future__ import annotations

import base64
import io
import json
import struct
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "acm-wildcard-and-apex-validation-name-is-answered-and-an-unpublished-sibling-is-rejected-with-nxdomain"
GROUP = "dns-data-plane"
SERVICES = ["acm", "route53"]

# The relay function sits outside any VPC and forwards one TCP query to a name server of the
# check's own zone; every outcome is a return value, it asserts nothing.
_RELAY_SRC = '''
import base64
import socket


def handler(event, context):
    try:
        addr = socket.getaddrinfo(event["server"], 53, socket.AF_INET, socket.SOCK_STREAM)[0][4][0]
        wire = base64.b64decode(event["query"])
        with socket.create_connection((addr, 53), timeout=5) as conn:
            conn.settimeout(5)
            conn.sendall(len(wire).to_bytes(2, "big") + wire)

            def take(n):
                data = b""
                while len(data) < n:
                    piece = conn.recv(n - len(data))
                    if not piece:
                        raise EOFError("connection closed after %d of %d bytes" % (len(data), n))
                    data += piece
                return data

            size = int.from_bytes(take(2), "big")
            return {"reply": base64.b64encode(take(size)).decode()}
    except Exception as exc:
        return {"error": type(exc).__name__ + ": " + str(exc)}
'''

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}
_QUERY_ID = 0x41C3
_T_CNAME = 5
_T_CAA = 257
_RCODE_NXDOMAIN = 3
_TAG = {"Key": "sim2real", "Value": "acm-dns"}
_BASELINE_TAG = {"Key": "sim2real-infra-dns-baseline", "Value": "true"}


def _teardown(undo, *not_found):
    """A cleanup that returns on the resource's own not-found codes and raises on anything else."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name, *, reads=3, interval_s=2.0, budget_s=180.0):
    """Delete a log group until several consecutive reads find it absent."""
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
                raise AssertionError(f"log group {name} kept coming back for {budget_s}s")
            time.sleep(interval_s)


def _poll(read, done, *, budget_s, what, interval_s=2.0):
    """Read until ``done(value)``; raise with the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"gave up after {budget_s}s waiting for {what}; last={value!r}")
        time.sleep(interval_s)


def _norm(name):
    return name.rstrip(".").lower()


def _encode_query(name, qtype):
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in _norm(name).split("."))
    # Flags 0: a plain query, recursion not desired.
    return struct.pack(">HHHHHH", _QUERY_ID, 0, 1, 0, 0, 0) + qname + b"\0" + struct.pack(">HH", qtype, 1)


def _read_name(msg, pos):
    labels, end, hops = [], None, 0
    while True:
        size = msg[pos]
        if size & 0xC0 == 0xC0:
            end = pos + 2 if end is None else end
            pos = ((size & 0x3F) << 8) | msg[pos + 1]
            hops += 1
            assert hops < 20, "name compression pointers loop"
            continue
        if size == 0:
            return ".".join(labels).lower(), (pos + 1 if end is None else end)
        labels.append(msg[pos + 1 : pos + 1 + size].decode("ascii"))
        pos += 1 + size


def _parse(msg):
    """Header bits plus the answer records; CNAME data is a name, CAA data is (flags, tag, value)."""
    qid, flags, qd, an, _ns, _ar = struct.unpack(">HHHHHH", msg[:12])
    pos = 12
    for _ in range(qd):
        _, pos = _read_name(msg, pos)
        pos += 4
    answers = []
    for _ in range(an):
        name, pos = _read_name(msg, pos)
        rtype, _cls, ttl, length = struct.unpack(">HHIH", msg[pos : pos + 10])
        pos += 10
        data = None
        if rtype == _T_CNAME:
            data = _read_name(msg, pos)[0]
        elif rtype == _T_CAA:
            tag_len = msg[pos + 1]
            data = (
                msg[pos],
                msg[pos + 2 : pos + 2 + tag_len].decode("ascii"),
                msg[pos + 2 + tag_len : pos + length].decode("ascii"),
            )
        pos += length
        answers.append({"name": name, "type": rtype, "ttl": ttl, "data": data})
    return {
        "id": qid,
        "response": bool(flags & 0x8000),
        "authoritative": bool(flags & 0x0400),
        "truncated": bool(flags & 0x0200),
        "rcode": flags & 0xF,
        "answers": answers,
    }


def _vantage(ctx):
    """Create the relay function behind a trust-only role; return the client and function name."""
    iam, lam, logs = ctx.client("iam"), ctx.client("lambda"), ctx.client("logs")
    role = ctx.unique_name("sim2real-acmdns-role-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[_TAG],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-acmdns-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    package = io.BytesIO()
    with zipfile.ZipFile(package, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _RELAY_SRC)
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn,
                Runtime="python3.12",
                Handler="index.handler",
                Role=role_arn,
                Code={"ZipFile": package.getvalue()},
                Timeout=30,
                Tags={"sim2real": "acm-dns"},
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            # A role created moments ago may not be assumable yet.
            if (
                err["Code"] != "InvalidParameterValueException"
                or "cannot be assumed" not in err["Message"]
                or attempt == 9
            ):
                raise
            time.sleep(min(2 * 2**attempt, 15))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    return lam, fn


def _ask(ctx, lam, fn, server, name, qtype):
    """Send one query for ``name`` to ``server`` through the function, log it, return the parse."""
    query = _encode_query(name, qtype)
    reply = None
    try:
        resp = lam.invoke(
            FunctionName=fn,
            Payload=json.dumps({"server": server, "query": base64.b64encode(query).decode()}).encode(),
        )
        body = json.loads(resp["Payload"].read())
        assert not resp.get("FunctionError"), f"the relay function failed to run: {body!r}"
        assert "reply" in body, f"the query to {server} got no reply: {body.get('error')!r}"
        reply = base64.b64decode(body["reply"])
    finally:
        ctx.dns_exchange(query, reply, vantage="function", service="acm")
    return _parse(reply)


def _baseline_zone(r53):
    """The account's delegated zone, found by tag: (zone id, apex without the dot, name servers)."""
    for page in r53.get_paginator("list_hosted_zones").paginate():
        for zone in page["HostedZones"]:
            if zone["Config"].get("PrivateZone"):
                continue
            zone_id = zone["Id"].split("/")[-1]
            found = r53.list_tags_for_resource(ResourceType="hostedzone", ResourceId=zone_id)
            if _BASELINE_TAG in found["ResourceTagSet"]["Tags"]:
                servers = r53.get_hosted_zone(Id=zone_id)["DelegationSet"]["NameServers"]
                assert len(servers) == 4, f"the zone's delegation set holds {servers!r}, expected four"
                return zone_id, _norm(zone["Name"]), servers
    raise AssertionError(
        "no public hosted zone carries the DNS baseline tag; the account has no delegated zone"
    )


def _fresh_domain(apex):
    """A name under the delegated zone short enough to leave room for ``www.`` within 64 octets."""
    name = f"s{uuid.uuid4().hex[:8]}.{apex}"
    assert len(name) + 4 <= 64, f"{name!r} leaves no room for a www. label within ACM's 64 octets"
    return name


def _wait_insync(r53, change_id):
    _poll(
        lambda: r53.get_change(Id=change_id.split("/")[-1])["ChangeInfo"]["Status"],
        lambda status: status == "INSYNC",
        budget_s=180,
        what="a Route 53 change to reach INSYNC",
    )


def _upsert(ctx, r53, zone_id, name, rtype, values):
    """Publish a record set with TTL 60, register its removal, and wait for INSYNC."""
    record = {
        "Name": name,
        "Type": rtype,
        "TTL": 60,
        "ResourceRecords": [{"Value": v} for v in values],
    }

    def remove() -> None:
        try:
            r53.change_resource_record_sets(
                HostedZoneId=zone_id,
                ChangeBatch={"Changes": [{"Action": "DELETE", "ResourceRecordSet": record}]},
            )
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] == "InvalidChangeBatch" and "not found" in err["Message"]:
                return
            raise

    change = r53.change_resource_record_sets(
        HostedZoneId=zone_id,
        ChangeBatch={"Changes": [{"Action": "UPSERT", "ResourceRecordSet": record}]},
    )["ChangeInfo"]["Id"]
    ctx.on_cleanup(remove)
    _wait_insync(r53, change)


def _request_certificate(ctx, acm, domain, sans=()):
    """Request a DNS-validated certificate and register its deletion."""
    arn = acm.request_certificate(
        DomainName=domain,
        SubjectAlternativeNames=[domain, *sans],
        ValidationMethod="DNS",
        IdempotencyToken=uuid.uuid4().hex[:30],
        Tags=[_TAG],
    )["CertificateArn"]
    ctx.on_cleanup(
        _teardown(lambda: acm.delete_certificate(CertificateArn=arn), "ResourceNotFoundException")
    )
    return arn


def _validation_records(acm, arn, names):
    """DomainValidationOptions keyed by requested name, polled until every name has its record."""

    def read():
        cert = acm.describe_certificate(CertificateArn=arn)["Certificate"]
        return {o["DomainName"]: o for o in cert.get("DomainValidationOptions", [])}

    options = _poll(
        read,
        lambda found: set(found) == set(names) and all("ResourceRecord" in o for o in found.values()),
        budget_s=180,
        what=f"validation records for {sorted(names)}",
    )
    return {name: opt["ResourceRecord"] for name, opt in options.items()}


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:endpoint", "plane:data", "requires:dns-baseline")
def run(ctx) -> None:
    """One published CNAME answers the validation name of both a domain and its wildcard, while the
    sibling name's own validation record is refused with NXDOMAIN until it is published.

    Reference: https://docs.aws.amazon.com/acm/latest/userguide/dns-validation.html
    """
    r53, acm = ctx.client("route53"), ctx.client("acm")
    zone_id, apex, servers = _baseline_zone(r53)
    domain = _fresh_domain(apex)
    wildcard, sibling = f"*.{domain}", f"www.{domain}"
    arn = _request_certificate(ctx, acm, domain, sans=[wildcard, sibling])
    records = _validation_records(acm, arn, [domain, wildcard, sibling])
    shared = (_norm(records[domain]["Name"]), _norm(records[domain]["Value"]))
    assert (_norm(records[wildcard]["Name"]), _norm(records[wildcard]["Value"])) == shared, (
        f"the wildcard's record {records[wildcard]!r} differs from the domain's {records[domain]!r}"
    )
    own = (_norm(records[sibling]["Name"]), _norm(records[sibling]["Value"]))
    assert own[0] != shared[0] and own[1] != shared[1], (
        f"the sibling's record {own!r} should share neither name nor value with {shared!r}"
    )

    _upsert(ctx, r53, zone_id, records[domain]["Name"], "CNAME", [records[domain]["Value"]])
    lam, fn = _vantage(ctx)
    reply = _poll(
        lambda: _ask(ctx, lam, fn, servers[0], records[wildcard]["Name"], _T_CNAME),
        lambda parsed: parsed["rcode"] == 0 and parsed["answers"],
        budget_s=90,
        what="the shared validation CNAME to be answered",
        interval_s=3.0,
    )
    assert reply["authoritative"], f"expected an authoritative answer, got {reply!r}"
    assert [(a["name"], a["type"], a["data"]) for a in reply["answers"]] == [
        (shared[0], _T_CNAME, shared[1])
    ], f"the answer section is {reply['answers']!r}, expected the one shared CNAME"

    before = _ask(ctx, lam, fn, servers[0], records[sibling]["Name"], _T_CNAME)
    assert before["authoritative"] and before["rcode"] == _RCODE_NXDOMAIN and not before["answers"], (
        f"the sibling's name is unpublished and should be NXDOMAIN, got {before!r}"
    )

    _upsert(ctx, r53, zone_id, records[sibling]["Name"], "CNAME", [records[sibling]["Value"]])
    after = _poll(
        lambda: _ask(ctx, lam, fn, servers[0], records[sibling]["Name"], _T_CNAME),
        lambda parsed: parsed["rcode"] == 0 and parsed["answers"],
        budget_s=90,
        what="the sibling's validation CNAME to be answered",
        interval_s=3.0,
    )
    assert [(a["name"], a["data"]) for a in after["answers"]] == [own], (
        f"the sibling's answer is {after['answers']!r}, expected only its own record {own!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
