"""route53-name-outside-every-zone-on-the-delegation-set-rejected-with-refused-until-its-zone-exists."""
from __future__ import annotations

import base64
import io
import ipaddress
import json
import re
import secrets
import struct
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "route53-name-outside-every-zone-on-the-delegation-set-rejected-with-refused-until-its-zone-exists"
GROUP = "authority"
SERVICES = ["route53"]

TYPE_A = 1
TYPE_NS = 2
NOERROR = 0
REFUSED = 5
TTL = 300
ZONE_ID = re.compile(r"^Z[A-Z0-9]{1,31}$")

# Sends one DNS message over TCP to the named server and returns the raw reply; it judges nothing.
FORWARDER = '''\
import base64, socket, struct

def handler(event, context):
    msg = base64.b64decode(event["message"])
    try:
        with socket.create_connection((event["server"], 53), timeout=5) as conn:
            conn.sendall(struct.pack(">H", len(msg)) + msg)
            data = b""
            while len(data) < 2 or len(data) < 2 + struct.unpack(">H", data[:2])[0]:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                data += chunk
    except OSError as exc:
        return {"failure": type(exc).__name__ + ": " + str(exc)}
    if len(data) < 2:
        return {"failure": "the server closed the connection without a reply"}
    size = struct.unpack(">H", data[:2])[0]
    return {"answer": base64.b64encode(data[2:2 + size]).decode()}
'''

ASSUME_BY_LAMBDA = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


def _teardown(undo, *not_found):
    """Run ``undo``; only the named not-found codes mean the resource is already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name, *, reads=3, interval_s=2.0, budget_s=120.0):
    """Delete log group ``name`` until ``reads`` reads in a row no longer list it."""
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
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _until(ctx, read, done, what, budget_s):
    """Read until ``done(value)``; raise naming the last value once the budget is spent."""
    left = ctx.time_left()
    if left is not None:
        budget_s = max(30.0, min(budget_s, left - 60.0))
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _apply(ctx, r53, zone_id, changes, what):
    """Submit one change batch and wait until Route 53 reports it INSYNC."""
    info = r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": changes})
    _until(ctx, lambda: r53.get_change(Id=info["ChangeInfo"]["Id"])["ChangeInfo"]["Status"],
           lambda s: s == "INSYNC", f"{what} reaching INSYNC", budget_s=300)


def _remove_zone(r53, zone_id, apex):
    """Delete every record set besides the apex NS and SOA, then the zone."""
    extra = [s for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id)
             for s in page["ResourceRecordSets"]
             if not (s["Type"] in ("NS", "SOA") and s["Name"].rstrip(".") == apex)]
    if extra:
        r53.change_resource_record_sets(
            HostedZoneId=zone_id,
            ChangeBatch={"Changes": [{"Action": "DELETE", "ResourceRecordSet": s} for s in extra]})
    r53.delete_hosted_zone(Id=zone_id)


def _forwarder(ctx):
    """A function outside any VPC whose role carries nothing but its trust policy."""
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    role = ctx.unique_name("sim2real-r53ref-role-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(ASSUME_BY_LAMBDA),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("forward.py", FORWARDER)
    fn = ctx.unique_name("sim2real-r53ref-fwd-")
    ctx.on_cleanup(lambda: _reap_log_group(ctx.client("logs"), f"/aws/lambda/{fn}"))
    for attempt in range(8):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.12", Handler="forward.handler", Role=role_arn,
                Code={"ZipFile": archive.getvalue()}, Timeout=20, MemorySize=128,
                Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            # A role made moments ago is refused until IAM has propagated it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 7:
                raise
            time.sleep(2 + 2 * attempt)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    return lam, fn


def _owner(msg, pos):
    """The name at ``pos`` with compression pointers followed, and the offset after it."""
    labels, end, hops = [], None, 0
    while True:
        size = msg[pos]
        if size & 0xC0 == 0xC0:
            if end is None:
                end = pos + 2
            pos = ((size & 0x3F) << 8) | msg[pos + 1]
            hops += 1
            assert hops < 64, "the reply's names loop through compression pointers"
            continue
        if size == 0:
            return ".".join(labels).lower(), (end if end is not None else pos + 1)
        labels.append(msg[pos + 1:pos + 1 + size].decode("ascii"))
        pos += 1 + size


def _section(msg, pos, count):
    """``count`` records from ``pos`` as (owner, type, value) and the offset after them."""
    records = []
    for _ in range(count):
        owner, pos = _owner(msg, pos)
        rtype, _cls, _ttl, size = struct.unpack(">HHIH", msg[pos:pos + 10])
        start = pos + 10
        if rtype == TYPE_A:
            value = str(ipaddress.IPv4Address(msg[start:start + size]))
        elif rtype == TYPE_NS:
            value = _owner(msg, start)[0]
        else:
            value = None
        records.append((owner, rtype, value))
        pos = start + size
    return records, pos


def _ask(ctx, lam, fn, server, name):
    """One A query for ``name``, recursion not desired, sent to ``server``; returns the parsed reply."""
    qid = secrets.randbits(16)
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in name.split(".")) + b"\0"
    query = struct.pack(">HHHHHH", qid, 0x0000, 1, 0, 0, 0) + qname + struct.pack(">HH", TYPE_A, 1)
    reply = None
    try:
        out = lam.invoke(FunctionName=fn, Payload=json.dumps(
            {"server": server, "message": base64.b64encode(query).decode()}).encode())
        body = json.loads(out["Payload"].read())
        assert "FunctionError" not in out, f"the forwarding function raised: {body!r}"
        assert "answer" in body, f"no reply came back for {name}: {body!r}"
        reply = base64.b64decode(body["answer"])
    finally:
        ctx.dns_exchange(query, reply, vantage="function", service="route53")
    rid, flags, qd, an, ns, _ar = struct.unpack(">HHHHHH", reply[:12])
    assert rid == qid and flags & 0x8000, f"the reply (id {rid}, flags {flags:#06x}) does not answer query {qid}"
    pos = 12
    for _ in range(qd):
        pos = _owner(reply, pos)[1] + 4
    answer, pos = _section(reply, pos, an)
    authority, _end = _section(reply, pos, ns)
    return {"rcode": flags & 0x000F, "aa": bool(flags & 0x0400), "answer": answer, "authority": authority}


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A zone's name server refuses a query for a name under an apex that no zone on its delegation
    set hosts, without answering it, and answers that name authoritatively once a zone for the apex
    is created on the same reusable delegation set.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/white-label-name-servers.html
    Reference: https://www.rfc-editor.org/rfc/rfc1035#section-4.1.1
    """
    r53 = ctx.client("route53")
    block = ipaddress.ip_network(ctx.network().cidr)
    shared = r53.create_reusable_delegation_set(CallerReference=ctx.unique_name("sim2real-r53ref-set-"))
    set_id = shared["DelegationSet"]["Id"].rsplit("/", 1)[-1]
    ctx.on_cleanup(_teardown(lambda: r53.delete_reusable_delegation_set(Id=set_id), "NoSuchDelegationSet"))
    assert re.fullmatch(r"N[A-Z0-9]{1,31}", set_id), f"the delegation set id has an unexpected shape: {len(set_id)} chars"
    set_servers = sorted(s.rstrip(".").lower() for s in shared["DelegationSet"]["NameServers"])
    assert len(set_servers) == 4, f"a reusable delegation set lists {len(set_servers)} name servers, not 4"

    def apex_for(label):
        return ctx.unique_name(f"sim2real-r53ref-{label}-").lower().replace("_", "-") + ".example.test"

    def zone(apex, value):
        made = r53.create_hosted_zone(
            Name=apex, CallerReference=ctx.unique_name("sim2real-r53ref-ref-"), DelegationSetId=set_id,
            HostedZoneConfig={"PrivateZone": False, "Comment": "sim2real refused outside the zones"})
        zone_id = made["HostedZone"]["Id"].rsplit("/", 1)[-1]
        ctx.on_cleanup(_teardown(lambda: _remove_zone(r53, zone_id, apex), "NoSuchHostedZone"))
        assert ZONE_ID.match(zone_id), f"the created zone id has an unexpected shape: {len(zone_id)} chars"
        r53.change_tags_for_resource(ResourceType="hostedzone", ResourceId=zone_id,
                                     AddTags=[{"Key": "sim2real", "Value": CHECK}])
        listed = sorted(s.rstrip(".").lower() for s in made["DelegationSet"]["NameServers"])
        assert listed == set_servers, f"the zone was given name servers {listed!r}, not its delegation set's"
        name = f"www.{apex}"
        _apply(ctx, r53, zone_id, [{"Action": "CREATE", "ResourceRecordSet": {
            "Name": name, "Type": "A", "TTL": TTL, "ResourceRecords": [{"Value": value}]}}], f"the record in {apex}")
        return name

    hosted_value = str(block.network_address + 31)
    later_value = str(block.network_address + 32)
    hosted = zone(apex_for("one"), hosted_value)
    later_apex = apex_for("two")
    later = f"www.{later_apex}"
    server = set_servers[0]
    lam, fn = _forwarder(ctx)

    control = _until(ctx, lambda: _ask(ctx, lam, fn, server, hosted),
                     lambda r: r["aa"] and r["answer"], f"an authoritative answer for {hosted}", budget_s=180)
    assert (control["rcode"], control["answer"]) == (NOERROR, [(hosted, TYPE_A, hosted_value)]), (
        f"the hosted zone's name must be answered with its A record, got {control!r}")

    refused = _ask(ctx, lam, fn, server, later)
    assert (refused["rcode"], refused["aa"], refused["answer"], refused["authority"]) == (REFUSED, False, [], []), (
        f"a name under an apex no zone on the set hosts must be refused with nothing answered, got {refused!r}")

    zone(later_apex, later_value)
    served = _until(ctx, lambda: _ask(ctx, lam, fn, server, later),
                    lambda r: r["rcode"] != REFUSED, f"the set's server answering {later}", budget_s=240)
    assert (served["rcode"], served["aa"], served["answer"]) == (NOERROR, True, [(later, TYPE_A, later_value)]), (
        f"once its zone exists on the set the server must answer {later} authoritatively, got {served!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
