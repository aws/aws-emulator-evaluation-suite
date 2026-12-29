"""route53-az-affinity-query-from-outside-a-vpc-without-a-global-record-rejected-with-nodata."""
from __future__ import annotations

import base64
import io
import json
import re
import struct
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "route53-az-affinity-query-from-outside-a-vpc-without-a-global-record-rejected-with-nodata"
GROUP = "dns-data-plane"
SERVICES = ["route53"]

# A relay outside any VPC: it forwards one length-prefixed DNS message over TCP to the named
# server and hands back the reply bytes, or the reason it has none.
_FORWARDER = '''
import base64
import socket


def _read_exactly(sock, count):
    data = b""
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            raise ConnectionError("server closed after %d of %d bytes" % (len(data), count))
        data += chunk
    return data


def handler(event, context):
    try:
        wire = base64.b64decode(event["message"])
        address = socket.gethostbyname(event["nameserver"])
        with socket.create_connection((address, 53), timeout=6) as sock:
            sock.settimeout(6)
            sock.sendall(struct_len(wire) + wire)
            size = int.from_bytes(_read_exactly(sock, 2), "big")
            return {"answer": base64.b64encode(_read_exactly(sock, size)).decode()}
    except Exception as exc:
        return {"failure": "%s: %s" % (type(exc).__name__, exc)}


def struct_len(wire):
    return len(wire).to_bytes(2, "big")
'''

_LAMBDA_TRUST = json.dumps(
    {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "lambda.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
)
_LABEL = "az-affinity-nodata"
_A = 1
_SOA = 6
_IN = 1
_IP_ONE = "192.0.2.71"
_IP_TWO = "192.0.2.72"


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name, *, reads=3, interval_s=2.0, budget_s=180.0):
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


def _wait_cap(ctx, wanted):
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 60.0))


def _until(read, ok, *, cap_s, label, pause_s=2.0):
    """Read until ``ok(value)``; past ``cap_s`` raise naming ``label`` and the last value."""
    deadline = time.monotonic() + cap_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{label} did not happen within {cap_s:.0f}s; last read {value!r}")
        time.sleep(pause_s)


def _question(name, ident):
    labels = name.rstrip(".").split(".")
    qname = b"".join(len(lab).to_bytes(1, "big") + lab.encode("ascii") for lab in labels) + b"\x00"
    # One question, no recursion requested: the zone's own name server answers from its data.
    return struct.pack(">6H", ident, 0x0000, 1, 0, 0, 0) + qname + struct.pack(">2H", _A, _IN)


def _past_name(buf, at):
    while buf[at] != 0:
        if buf[at] >= 0xC0:
            return at + 2
        at += buf[at] + 1
    return at + 1


def _decode(buf):
    """RCODE, the AA flag, the A addresses of the answer section and the authority record types."""
    _ident, flags, qdcount, ancount, nscount = struct.unpack(">5H", buf[:10])
    at = 12
    for _ in range(qdcount):
        at = _past_name(buf, at) + 4
    found, authority = [], []
    for index in range(ancount + nscount):
        at = _past_name(buf, at)
        rtype, _klass, _ttl, rdlen = struct.unpack(">2HIH", buf[at : at + 10])
        at += 10
        if index < ancount and rtype == _A and rdlen == 4:
            found.append(".".join(str(octet) for octet in buf[at : at + 4]))
        elif index >= ancount:
            authority.append(rtype)
        at += rdlen
    return {
        "rcode": flags & 0x000F,
        "aa": bool(flags & 0x0400),
        "a": sorted(found),
        "answers": ancount,
        "authority": authority,
    }


def _relay(ctx):
    """Create the out-of-VPC forwarding function; returns a callable asking one A question."""
    iam, lam, logs = ctx.client("iam"), ctx.client("lambda"), ctx.client("logs")
    role_name = ctx.unique_name("sim2real-r53azn-role-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=_LAMBDA_TRUST,
        Tags=[{"Key": "sim2real", "Value": _LABEL}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(role_name)}", role_arn), (
        f"CreateRole returned a role ARN of unexpected form for a role named {role_name!r}"
    )

    fn_name = ctx.unique_name("sim2real-r53azn-fwd-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn_name}"))
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("forwarder.py", _FORWARDER)
    for attempt in range(1, 11):
        try:
            lam.create_function(
                FunctionName=fn_name,
                Runtime="python3.13",
                Handler="forwarder.handler",
                Role=role_arn,
                Code={"ZipFile": archive.getvalue()},
                Timeout=20,
                MemorySize=128,
                Tags={"sim2real": _LABEL},
            )
            break
        except ClientError as exc:
            # A role IAM created moments ago is refused until Lambda can assume it.
            err = exc.response["Error"]
            not_yet = err["Code"] == "InvalidParameterValueException" and "assume" in err["Message"]
            if not not_yet or attempt == 10:
                raise
            time.sleep(min(2**attempt, 20))
    ctx.on_cleanup(
        _teardown(lambda: lam.delete_function(FunctionName=fn_name), "ResourceNotFoundException")
    )
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )

    counter = iter(range(0x5B10, 0x5BFF))

    def ask(nameserver, name):
        message = _question(name, next(counter))
        reply = None
        try:
            out = lam.invoke(
                FunctionName=fn_name,
                Payload=json.dumps(
                    {"nameserver": nameserver, "message": base64.b64encode(message).decode()}
                ).encode(),
            )
            result = json.loads(out["Payload"].read())
            assert not out.get("FunctionError"), f"the forwarding function errored: {result!r}"
            assert "answer" in result, f"{nameserver} sent no reply: {result.get('failure')!r}"
            reply = base64.b64decode(result["answer"])
        finally:
            ctx.dns_exchange(message, reply, vantage="function", service="route53")
        return _decode(reply)

    return ask


def _drop_zone(r53, zone_id):
    """Delete the records the check added, then the zone."""
    mine = [
        {"Action": "DELETE", "ResourceRecordSet": rrs}
        for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id)
        for rrs in page["ResourceRecordSets"]
        if rrs["Type"] == "A"
    ]
    if mine:
        r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": mine})
    r53.delete_hosted_zone(Id=zone_id)


def _az_record(name, set_id, value, location_type, location_id):
    return {
        "Action": "CREATE",
        "ResourceRecordSet": {
            "Name": name,
            "Type": "A",
            "SetIdentifier": set_id,
            "TTL": 60,
            "ResourceRecords": [{"Value": value}],
            "AZAffinity": {"LocationType": location_type, "LocationId": location_id},
        },
    }


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """A name with only a Region AZ-affinity record gets no answer for a query sent to the zone's
    name server from outside a VPC: NOERROR, no answer, the SOA; a name with a Global record does.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/routing-policy-azaffinity.html
    """
    r53 = ctx.client("route53")
    apex = ctx.unique_name("sim2real-r53azn-").lower().replace("_", "-") + ".example.net."
    zone = r53.create_hosted_zone(
        Name=apex,
        CallerReference=ctx.unique_name("sim2real-r53azn-ref-"),
        HostedZoneConfig={"PrivateZone": False, "Comment": "az affinity without global"},
    )
    zone_id = zone["HostedZone"]["Id"].rsplit("/", 1)[-1]
    ctx.on_cleanup(_teardown(lambda: _drop_zone(r53, zone_id), "NoSuchHostedZone"))
    assert zone["HostedZone"]["Id"].startswith("/hostedzone/"), (
        f"HostedZone.Id lacks the /hostedzone/ prefix: {len(zone['HostedZone']['Id'])} characters"
    )
    assert re.fullmatch(r"[A-Z0-9]{1,32}", zone_id), (
        f"the hosted zone id is not 1-32 upper-case letters and digits: {len(zone_id)} characters"
    )
    r53.change_tags_for_resource(
        ResourceType="hostedzone",
        ResourceId=zone_id,
        AddTags=[{"Key": "sim2real", "Value": _LABEL}],
    )
    nameservers = zone["DelegationSet"]["NameServers"]
    assert nameservers, f"the new zone lists no name servers: {zone['DelegationSet']!r}"
    host = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\.?")
    for server in nameservers:
        assert host.fullmatch(server), f"name server {server!r} is not a DNS host name"

    regional_only = f"regional.{apex}"
    covered = f"covered.{apex}"
    batch = [
        _az_record(regional_only, "home-region", _IP_ONE, "Region", ctx.region),
        _az_record(covered, "home-region", _IP_ONE, "Region", ctx.region),
        _az_record(covered, "everywhere", _IP_TWO, "Global", "global"),
    ]
    change = r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": batch})
    assert change["ChangeInfo"]["Id"].startswith("/change/"), (
        f"ChangeInfo.Id lacks the /change/ prefix: {len(change['ChangeInfo']['Id'])} characters"
    )
    change_id = change["ChangeInfo"]["Id"].rsplit("/", 1)[-1]
    assert re.fullmatch(r"[A-Z0-9]{1,32}", change_id), (
        f"the change id is not 1-32 upper-case letters and digits: {len(change_id)} characters"
    )
    _until(
        lambda: r53.get_change(Id=change_id)["ChangeInfo"]["Status"],
        lambda status: status == "INSYNC",
        cap_s=_wait_cap(ctx, 240.0),
        label="the record change reaching INSYNC",
    )
    stored = sorted(
        (rrs["Name"], rrs["SetIdentifier"])
        for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id)
        for rrs in page["ResourceRecordSets"]
        if rrs["Type"] == "A"
    )
    assert (regional_only, "home-region") in stored, (
        f"the Region-only record of {regional_only} is not stored; the zone holds {stored!r}"
    )

    ask = _relay(ctx)
    control = _until(
        lambda: ask(nameservers[0], covered),
        lambda reply: reply["rcode"] == 0 and reply["a"],
        cap_s=_wait_cap(ctx, 90.0),
        label=f"an A answer for {covered}",
        pause_s=3.0,
    )
    assert control["a"] == [_IP_TWO], (
        f"{covered} was answered with {control['a']!r}; expected its Global record {_IP_TWO!r}"
    )

    # NXDOMAIN would mean the name server has not loaded the name yet; NOERROR is the verdict.
    refused = _until(
        lambda: ask(nameservers[0], regional_only),
        lambda reply: reply["rcode"] == 0,
        cap_s=_wait_cap(ctx, 90.0),
        label=f"a NOERROR reply for {regional_only}",
        pause_s=3.0,
    )
    assert refused["aa"], f"the reply for {regional_only} is not authoritative: {refused!r}"
    assert refused["answers"] == 0, (
        f"{regional_only} has no Global record, yet a query from outside a VPC got "
        f"{refused['answers']} answer(s): {refused['a']!r}"
    )
    assert refused["authority"] == [_SOA], (
        f"the empty reply for {regional_only} carries authority types {refused['authority']!r}, "
        f"expected the zone's SOA alone"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
