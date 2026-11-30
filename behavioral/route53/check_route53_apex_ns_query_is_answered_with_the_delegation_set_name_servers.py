"""route53-apex-ns-query-is-answered-with-the-delegation-set-name-servers."""
from __future__ import annotations

import base64
import io
import json
import struct
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "route53-apex-ns-query-is-answered-with-the-delegation-set-name-servers"
GROUP = "dns-data-plane"
SERVICES = ["route53"]

# A function outside any VPC relays one TCP query to a name server of the check's own zone, so the
# runner needs no outbound port 53. It decides nothing: every outcome is a return value.
_RELAY_SRC = '''
import base64
import socket


def handler(event, context):
    try:
        host = socket.getaddrinfo(event["server"], 53, socket.AF_INET, socket.SOCK_STREAM)[0][4][0]
        msg = base64.b64decode(event["query"])
        with socket.create_connection((host, 53), timeout=5) as sock:
            sock.settimeout(5)
            sock.sendall(len(msg).to_bytes(2, "big") + msg)
            buf = b""
            while len(buf) < 2:
                chunk = sock.recv(2 - len(buf))
                if not chunk:
                    return {"error": "closed before the length prefix"}
                buf += chunk
            want = int.from_bytes(buf, "big")
            body = b""
            while len(body) < want:
                chunk = sock.recv(want - len(body))
                if not chunk:
                    return {"error": "closed mid-message"}
                body += chunk
        return {"reply": base64.b64encode(body).decode()}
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
_QUERY_ID = 0x5A17
_TYPE_NS = 2


def _teardown(undo, *not_found):
    """A cleanup that returns only on the resource's own not-found codes and raises the rest."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name, *, reads=3, interval_s=2.0, budget_s=180.0):
    """Delete the function's log group until several consecutive reads find it absent."""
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
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"gave up after {budget_s}s waiting for {what}; last={value!r}")
        time.sleep(interval_s)


def _encode_query(name, qtype):
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in name.rstrip(".").split("."))
    # Flags 0: a plain query with recursion not desired.
    return struct.pack(">HHHHHH", _QUERY_ID, 0, 1, 0, 0, 0) + qname + b"\0" + struct.pack(">HH", qtype, 1)


def _read_name(msg, pos):
    labels, end, hops = [], None, 0
    while True:
        size = msg[pos]
        if size & 0xC0 == 0xC0:
            end = pos + 2 if end is None else end
            pos = ((size & 0x3F) << 8) | msg[pos + 1]
            hops += 1
            assert hops < 20, "compression pointers loop"
            continue
        if size == 0:
            return ".".join(labels).lower(), (pos + 1 if end is None else end)
        labels.append(msg[pos + 1 : pos + 1 + size].decode("ascii"))
        pos += 1 + size


def _parse(msg):
    """The header fields and the answer records of a reply; NS rdata is decoded to a name."""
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
        data = _read_name(msg, pos)[0] if rtype == _TYPE_NS else None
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
    """A function with a trust-only role and no VPC; returns the lambda client and its name."""
    iam, lam, logs = ctx.client("iam"), ctx.client("lambda"), ctx.client("logs")
    role = ctx.unique_name("sim2real-r53ns-role-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": "apex-ns-query"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-r53ns-fn-")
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
                Tags={"sim2real": "apex-ns-query"},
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


def _ask(ctx, lam, fn, server, name):
    """Send one NS query for ``name`` to ``server`` through the function and log it."""
    query = _encode_query(name, _TYPE_NS)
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
        ctx.dns_exchange(query, reply, vantage="function", service="route53")
    return _parse(reply)


def _norm(host):
    return host.rstrip(".").lower()


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A public zone's name server answers an NS query for the zone apex authoritatively with
    exactly the four name servers of the zone's delegation set, at the TTL of the apex NS record.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/SOA-NSrecords.html
    """
    r53 = ctx.client("route53")
    zone_name = ctx.unique_name("sim2real-r53ns-").lower().replace("_", "-") + ".example.test."
    created = r53.create_hosted_zone(
        Name=zone_name,
        CallerReference=ctx.unique_name("sim2real-cr-"),
        HostedZoneConfig={"PrivateZone": False, "Comment": "apex NS answer"},
    )
    zone_id = created["HostedZone"]["Id"].split("/")[-1]
    ctx.on_cleanup(_teardown(lambda: r53.delete_hosted_zone(Id=zone_id), "NoSuchHostedZone"))
    r53.change_tags_for_resource(
        ResourceType="hostedzone",
        ResourceId=zone_id,
        AddTags=[{"Key": "sim2real", "Value": "apex-ns-query"}],
    )

    servers = r53.get_hosted_zone(Id=zone_id)["DelegationSet"]["NameServers"]
    assert len(servers) == 4 and len({_norm(s) for s in servers}) == 4, (
        f"the delegation set holds {servers!r}, expected four distinct name servers"
    )

    change_id = created["ChangeInfo"]["Id"].split("/")[-1]
    _poll(
        lambda: r53.get_change(Id=change_id)["ChangeInfo"]["Status"],
        lambda status: status == "INSYNC",
        budget_s=180,
        what="the zone creation change to reach INSYNC",
    )

    stored = [
        rs
        for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id)
        for rs in page["ResourceRecordSets"]
        if rs["Type"] == "NS" and _norm(rs["Name"]) == _norm(zone_name)
    ]
    assert len(stored) == 1, f"expected one apex NS record set, found {len(stored)}"
    stored_values = {_norm(r["Value"]) for r in stored[0]["ResourceRecords"]}
    assert stored_values == {_norm(s) for s in servers}, (
        f"the apex NS record set holds {sorted(stored_values)!r}, the delegation set {sorted(servers)!r}"
    )

    lam, fn = _vantage(ctx)
    reply = _poll(
        lambda: _ask(ctx, lam, fn, servers[0], zone_name),
        lambda parsed: parsed["rcode"] == 0 and parsed["answers"],
        budget_s=90,
        what="the first name server to answer the apex NS query",
        interval_s=3.0,
    )

    assert reply["id"] == _QUERY_ID and reply["response"], f"the reply is not an answer to the query: {reply!r}"
    assert reply["authoritative"] and not reply["truncated"], (
        f"expected an authoritative, complete answer, got {reply!r}"
    )
    types = {a["type"] for a in reply["answers"]}
    assert types == {_TYPE_NS}, f"the answer section holds record types {sorted(types)!r}, expected only NS"
    assert {a["name"] for a in reply["answers"]} == {_norm(zone_name)}, (
        f"the answers are owned by {sorted({a['name'] for a in reply['answers']})!r}, expected the apex"
    )
    answered = sorted(_norm(a["data"]) for a in reply["answers"])
    assert answered == sorted(_norm(s) for s in servers), (
        f"the NS answer names {answered!r}, the delegation set is {sorted(_norm(s) for s in servers)!r}"
    )
    assert {a["ttl"] for a in reply["answers"]} == {stored[0]["TTL"]}, (
        f"the NS answer carries TTLs {sorted({a['ttl'] for a in reply['answers']})!r}, "
        f"the record set's TTL is {stored[0]['TTL']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
