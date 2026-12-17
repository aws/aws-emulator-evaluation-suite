"""vpc-resolver-query-without-recursion-desired-rejected."""
from __future__ import annotations

import base64
import io
import ipaddress
import json
import re
import struct
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vpc-resolver-query-without-recursion-desired-rejected"
GROUP = "vpc-resolver"
SERVICES = ["ec2", "route53"]

_RECORD_ADDRESS = "198.51.100.23"

# The function only carries bytes to the resolver over TCP 53 and back; it never interprets them.
_RELAY = r'''
import base64
import socket
import struct


def handler(event, context):
    try:
        query = base64.b64decode(event["query"])
        with socket.create_connection((event["server"], 53), timeout=5) as sock:
            sock.sendall(struct.pack("!H", len(query)) + query)
            head = b""
            while len(head) < 2:
                chunk = sock.recv(2 - len(head))
                if not chunk:
                    return {"error": "connection closed before the length prefix"}
                head += chunk
            size = struct.unpack("!H", head)[0]
            body = b""
            while len(body) < size:
                chunk = sock.recv(size - len(body))
                if not chunk:
                    return {"error": "connection closed mid-message"}
                body += chunk
        return {"reply": base64.b64encode(body).decode()}
    except Exception as exc:
        return {"error": type(exc).__name__ + ": " + str(exc)}
'''

_ENI_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["ec2:CreateNetworkInterface", "ec2:DescribeNetworkInterfaces",
                   "ec2:DeleteNetworkInterface"],
        "Resource": "*",
    }],
}


def _teardown(undo, *not_found):
    """A cleanup that raises unless the delete succeeded or the resource is already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(read, done, *, what, budget_s=240.0):
    """Read until ``done(value)``; raise naming the last value once the budget is spent."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s}s; last read {value!r}")
        time.sleep(2.0)


def _query(name, *, rd, qid):
    """A DNS query message for the A record of ``name``, with the RD flag set as given."""
    flags = 0x0100 if rd else 0x0000
    labels = b"".join(bytes([len(p)]) + p.encode() for p in name.rstrip(".").split("."))
    return struct.pack("!HHHHHH", qid, flags, 1, 0, 0, 0) + labels + b"\x00" + struct.pack("!HH", 1, 1)


def _skip_name(buf, off):
    while True:
        length = buf[off]
        if length & 0xC0 == 0xC0:
            return off + 2
        if length == 0:
            return off + 1
        off += 1 + length


def _parse(buf):
    """(id, flags, rcode, [(type, rdata)] of the answer section) of a DNS reply."""
    qid, flags, qd, an, _ns, _ar = struct.unpack("!HHHHHH", buf[:12])
    off = 12
    for _ in range(qd):
        off = _skip_name(buf, off) + 4
    answers = []
    for _ in range(an):
        off = _skip_name(buf, off)
        rtype, _cls, _ttl, rdlen = struct.unpack("!HHIH", buf[off:off + 10])
        off += 10
        rdata = buf[off:off + rdlen]
        answers.append((rtype, str(ipaddress.IPv4Address(rdata)) if rtype == 1 else rdata.hex()))
        off += rdlen
    return qid, flags, flags & 0x000F, answers


def _ask(ctx, lam, fn, server, query):
    """Send ``query`` to ``server`` through the in-VPC relay; log it; return the reply bytes."""
    reply = None
    try:
        out = json.loads(lam.invoke(FunctionName=fn, Payload=json.dumps(
            {"server": server, "query": base64.b64encode(query).decode()}))["Payload"].read())
        assert "reply" in out, f"the relay could not reach {server}: {out!r}"
        reply = base64.b64decode(out["reply"])
    finally:
        ctx.dns_exchange(query, reply, vantage="vpc", service="route53")
    return reply


def _relay_zip():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("relay.py", _RELAY)
    return buf.getvalue()


def _drop_role(iam, role):
    iam.delete_role_policy(RoleName=role, PolicyName="eni")
    iam.delete_role(RoleName=role)


def _drop_zone(r53, zone_id):
    """Delete the records the check added, then the zone itself."""
    mine = [r for page in r53.get_paginator("list_resource_record_sets").paginate(
        HostedZoneId=zone_id) for r in page["ResourceRecordSets"] if r["Type"] not in ("NS", "SOA")]
    if mine:
        r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": [
            {"Action": "DELETE", "ResourceRecordSet": r} for r in mine]})
    r53.delete_hosted_zone(Id=zone_id)


def _await_zone(ctx, lam, fn, resolver, warm):
    """Recursive queries for never-asked names under ``warm`` until the private zone answers.

    A fresh name per attempt keeps a cached NXDOMAIN from standing in for the zone's answer.
    """
    rcodes = []
    for attempt in range(25):
        _qid, _flags, rcode, answers = _parse(_ask(
            ctx, lam, fn, resolver, _query(f"w{attempt}.{warm}", rd=True, qid=0x5000 + attempt)))
        if rcode == 0 and answers:
            return
        rcodes.append(rcode)
        time.sleep(2.0)
    raise AssertionError(f"the private zone never answered inside the VPC; rcodes {rcodes!r}")


def _relay(ctx, net):
    """Deploy the relay function into the run network's subnets and wait until it is Active."""
    iam, lam = ctx.client("iam"), ctx.client("lambda")
    role = ctx.unique_name("sim2real-xsvc-rd")[:64]
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                                                "Principal": {"Service": "lambda.amazonaws.com"}}]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(role)}", arn), (
        f"CreateRole returned {arn!r}, not arn:<partition>:iam::<account>:role/<name>"
    )
    iam.put_role_policy(RoleName=role, PolicyName="eni", PolicyDocument=json.dumps(_ENI_POLICY))
    fn = role
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=arn, Handler="relay.handler",
                Code={"ZipFile": _relay_zip()}, Timeout=20, MemorySize=128,
                VpcConfig={"SubnetIds": net.subnet_ids[:2],
                           "SecurityGroupIds": [net.security_group_id]},
                Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            # A new role is not assumable, or its ENI permissions not visible, for a few seconds.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    _wait_for(lambda: lam.get_function_configuration(FunctionName=fn)["State"],
              lambda s: s in ("Active", "Failed"), what=f"function {fn} Active", budget_s=420.0)
    state = lam.get_function_configuration(FunctionName=fn)
    assert state["State"] == "Active", f"the relay function is {state['State']!r}: {state.get('StateReason')!r}"
    return lam, fn


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """The VPC's Route 53 Resolver answers only recursive queries: with RD set it answers a private
    hosted zone record, and the same query with RD clear is refused.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/resolver.html
    """
    ec2 = ctx.client("ec2")
    r53 = ctx.client("route53")
    net = ctx.network()
    vpc = ec2.describe_vpcs(VpcIds=[net.vpc_id])["Vpcs"][0]
    resolver = str(ipaddress.ip_network(vpc["CidrBlock"]).network_address + 2)

    zone_name = f"{ctx.unique_name('rd').lower()}.example.test"
    record_name = f"host.{zone_name}."
    zone = r53.create_hosted_zone(
        Name=zone_name, CallerReference=str(uuid.uuid4()),
        VPC={"VPCRegion": ctx.region, "VPCId": net.vpc_id},
        HostedZoneConfig={"Comment": "sim2real private zone", "PrivateZone": True})
    assert re.fullmatch(r"/hostedzone/Z[A-Z0-9]+", zone["HostedZone"]["Id"]), (
        f"CreateHostedZone returned zone id {zone['HostedZone']['Id']!r}, not /hostedzone/Z..."
    )
    zone_id = zone["HostedZone"]["Id"].split("/")[-1]
    ctx.on_cleanup(_teardown(lambda: _drop_zone(r53, zone_id), "NoSuchHostedZone"))
    assert zone["HostedZone"]["Config"]["PrivateZone"] is True, f"zone config {zone['HostedZone']['Config']!r}"
    change = r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": [{
        "Action": "CREATE", "ResourceRecordSet": {
            "Name": record_name, "Type": "A", "TTL": 60,
            "ResourceRecords": [{"Value": _RECORD_ADDRESS}]}}, {
        "Action": "CREATE", "ResourceRecordSet": {
            "Name": f"*.warm.{zone_name}.", "Type": "A", "TTL": 60,
            "ResourceRecords": [{"Value": "198.51.100.24"}]}}]})["ChangeInfo"]["Id"]
    assert re.fullmatch(r"/change/C[A-Z0-9]+", change), (
        f"ChangeResourceRecordSets returned change id {change!r}, not /change/C..."
    )
    _wait_for(lambda: r53.get_change(Id=change)["ChangeInfo"]["Status"], lambda s: s == "INSYNC",
              what="the record changes INSYNC")

    lam, fn = _relay(ctx, net)
    _await_zone(ctx, lam, fn, resolver, f"warm.{zone_name}")

    qid, flags, rcode, answers = _parse(
        _ask(ctx, lam, fn, resolver, _query(record_name, rd=True, qid=0x5101)))
    assert (qid, bool(flags & 0x8000), bool(flags & 0x0080)) == (0x5101, True, True), (
        f"the recursive query's reply has id {qid:#06x} and flags {flags:#06x}; expected id 0x5101 "
        f"with QR and RA set"
    )
    assert (rcode, answers) == (0, [(1, _RECORD_ADDRESS)]), (
        f"with RD set the resolver answered rcode {rcode} and {answers!r}, not NOERROR with "
        f"the zone's A record {_RECORD_ADDRESS}"
    )

    qid, flags, rcode, answers = _parse(
        _ask(ctx, lam, fn, resolver, _query(record_name, rd=False, qid=0x5102)))
    assert (qid, bool(flags & 0x8000)) == (0x5102, True), (
        f"the non-recursive query's reply has id {qid:#06x} and flags {flags:#06x}"
    )
    assert (rcode, answers) == (5, []), (
        f"with RD clear the resolver answered rcode {rcode} and {answers!r}, not REFUSED (5) "
        f"with no answer"
    )

    # The refusal is the RD bit alone: the identical query with RD set is answered again.
    _qid, _flags, rcode, answers = _parse(
        _ask(ctx, lam, fn, resolver, _query(record_name, rd=True, qid=0x5103)))
    assert (rcode, answers) == (0, [(1, _RECORD_ADDRESS)]), (
        f"after the refusal a recursive query answered rcode {rcode} and {answers!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
