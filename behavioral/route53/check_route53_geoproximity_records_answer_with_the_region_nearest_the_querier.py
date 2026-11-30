"""route53-geoproximity-records-answer-with-the-region-nearest-the-querier."""
from __future__ import annotations

import base64
import io
import json
import struct
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "route53-geoproximity-records-answer-with-the-region-nearest-the-querier"
GROUP = "dns-data-plane"
SERVICES = ["route53"]

# The function sits outside any VPC and only relays one TCP query to a name server of the check's
# own zone; every outcome is a return value, so the assertions live in the check.
_RELAY_SRC = '''
import base64
import socket


def handler(event, context):
    try:
        ip = socket.getaddrinfo(event["server"], 53, socket.AF_INET, socket.SOCK_STREAM)[0][4][0]
        msg = base64.b64decode(event["query"])
        with socket.create_connection((ip, 53), timeout=5) as conn:
            conn.settimeout(5)
            conn.sendall(len(msg).to_bytes(2, "big") + msg)
            head = b""
            while len(head) < 2:
                part = conn.recv(2 - len(head))
                if not part:
                    return {"error": "closed before the length prefix"}
                head += part
            size = int.from_bytes(head, "big")
            body = b""
            while len(body) < size:
                part = conn.recv(size - len(body))
                if not part:
                    return {"error": "closed mid-message"}
                body += part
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
_TAG = "geoproximity-nearest"
_QUERY_ID = 0x6E02
_TYPE_A = 1
_NEAR_IP = "192.0.2.10"
_FAR_IP = "192.0.2.20"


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


def _encode_query(name):
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in name.rstrip(".").split("."))
    # Flags 0: a plain query with recursion not desired.
    return struct.pack(">HHHHHH", _QUERY_ID, 0, 1, 0, 0, 0) + qname + b"\0" + struct.pack(">HH", _TYPE_A, 1)


def _skip_name(msg, pos):
    while True:
        size = msg[pos]
        if size & 0xC0 == 0xC0:
            return pos + 2
        if size == 0:
            return pos + 1
        pos += 1 + size


def _parse(msg):
    """The header flags and the A addresses in the answer section of a reply."""
    _qid, flags, qd, an, _ns, _ar = struct.unpack(">HHHHHH", msg[:12])
    pos = 12
    for _ in range(qd):
        pos = _skip_name(msg, pos) + 4
    addresses = []
    for _ in range(an):
        pos = _skip_name(msg, pos)
        rtype, _cls, _ttl, length = struct.unpack(">HHIH", msg[pos : pos + 10])
        pos += 10
        if rtype == _TYPE_A and length == 4:
            addresses.append(".".join(str(b) for b in msg[pos : pos + 4]))
        pos += length
    return {
        "authoritative": bool(flags & 0x0400),
        "rcode": flags & 0xF,
        "addresses": addresses,
    }


def _vantage(ctx):
    """A function with a trust-only role and no VPC; returns the lambda client and its name."""
    iam, lam, logs = ctx.client("iam"), ctx.client("lambda"), ctx.client("logs")
    role = ctx.unique_name("sim2real-r53geo-role-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": _TAG}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-r53geo-fn-")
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
                Tags={"sim2real": _TAG},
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
    """Send one A query for ``name`` to ``server`` through the function and log it."""
    query = _encode_query(name)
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


def _empty_and_delete_zone(r53, zone_id):
    """Delete every record set but the apex NS and SOA, then the zone."""
    doomed = [
        {"Action": "DELETE", "ResourceRecordSet": rs}
        for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id)
        for rs in page["ResourceRecordSets"]
        if rs["Type"] not in ("NS", "SOA")
    ]
    if doomed:
        r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": doomed})
    r53.delete_hosted_zone(Id=zone_id)


def _geo_record(name, identifier, ip, location):
    return {
        "Action": "CREATE",
        "ResourceRecordSet": {
            "Name": name,
            "Type": "A",
            "SetIdentifier": identifier,
            "TTL": 60,
            "ResourceRecords": [{"Value": ip}],
            "GeoProximityLocation": location,
        },
    }


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A query for a name with geoproximity records is answered with the one record whose Region
    is nearest the querier, whichever record holds which value; a bias moves that choice.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/routing-policy-geoproximity.html
    """
    r53 = ctx.client("route53")
    near_region = ctx.region
    far_region = "eu-central-1" if ctx.region.startswith("us-") else "us-east-1"

    zone_name = ctx.unique_name("sim2real-r53geo-").lower().replace("_", "-") + ".example.test."
    created = r53.create_hosted_zone(
        Name=zone_name,
        CallerReference=ctx.unique_name("sim2real-cr-"),
        HostedZoneConfig={"PrivateZone": False, "Comment": "geoproximity answers"},
    )
    zone_id = created["HostedZone"]["Id"].split("/")[-1]
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_zone(r53, zone_id), "NoSuchHostedZone"))
    r53.change_tags_for_resource(
        ResourceType="hostedzone", ResourceId=zone_id, AddTags=[{"Key": "sim2real", "Value": _TAG}]
    )
    servers = r53.get_hosted_zone(Id=zone_id)["DelegationSet"]["NameServers"]
    assert servers, f"the zone has no delegated name servers: {servers!r}"

    plain = f"plain.{zone_name}"
    swapped = f"swapped.{zone_name}"
    biased = f"biased.{zone_name}"
    changes = [
        _geo_record(plain, "near", _NEAR_IP, {"AWSRegion": near_region}),
        _geo_record(plain, "far", _FAR_IP, {"AWSRegion": far_region}),
        # The values trade places, so an answer chosen by record order or value cannot pass both.
        _geo_record(swapped, "near", _FAR_IP, {"AWSRegion": near_region}),
        _geo_record(swapped, "far", _NEAR_IP, {"AWSRegion": far_region}),
        _geo_record(biased, "near", _NEAR_IP, {"AWSRegion": near_region, "Bias": -99}),
        _geo_record(biased, "far", _FAR_IP, {"AWSRegion": far_region, "Bias": 99}),
    ]
    change_id = r53.change_resource_record_sets(
        HostedZoneId=zone_id, ChangeBatch={"Changes": changes}
    )["ChangeInfo"]["Id"].split("/")[-1]
    _poll(
        lambda: r53.get_change(Id=change_id)["ChangeInfo"]["Status"],
        lambda status: status == "INSYNC",
        budget_s=180,
        what="the record change to reach INSYNC",
    )

    stored = {
        (rs["Name"].rstrip(".").lower(), rs["SetIdentifier"]): rs
        for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id)
        for rs in page["ResourceRecordSets"]
        if rs["Type"] == "A"
    }
    kept = stored[(biased.rstrip("."), "near")]["GeoProximityLocation"]
    assert kept.get("AWSRegion") == near_region and kept.get("Bias") == -99, (
        f"the stored geoproximity location is {kept!r}, expected the Region {near_region!r} with bias -99"
    )

    lam, fn = _vantage(ctx)

    def answer(name):
        return _poll(
            lambda: _ask(ctx, lam, fn, servers[0], name),
            lambda parsed: parsed["rcode"] == 0 and parsed["addresses"],
            budget_s=90,
            what=f"a name server to answer {name}",
            interval_s=3.0,
        )

    first = answer(plain)
    assert first["authoritative"], f"the answer for {plain} is not authoritative: {first!r}"
    assert first["addresses"] == [_NEAR_IP], (
        f"{plain} was answered with {first['addresses']!r}, expected only the record of "
        f"{near_region!r} ({_NEAR_IP!r}) for a querier in that Region"
    )
    second = answer(swapped)
    assert second["addresses"] == [_FAR_IP], (
        f"{swapped} was answered with {second['addresses']!r}, expected only the record of "
        f"{near_region!r} ({_FAR_IP!r}) for a querier in that Region"
    )
    third = answer(biased)
    assert third["addresses"] == [_FAR_IP], (
        f"{biased} was answered with {third['addresses']!r}, expected the record of {far_region!r} "
        f"({_FAR_IP!r}) once its bias is 99 and the nearer record's is -99"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
