"""route53-private-zone-name-rejected-with-nxdomain-from-a-vpc-outside-its-associations."""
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

CHECK = "route53-private-zone-name-rejected-with-nxdomain-from-a-vpc-outside-its-associations"
GROUP = "private-zone-visibility"
SERVICES = ["route53"]

TYPE_A = 1
NOERROR = 0
NXDOMAIN = 3
RECORD_TTL = 60
ZONE_ID = re.compile(r"^Z[A-Z0-9]{1,31}$")

# The function forwards one DNS message over TCP and hands back the raw reply; it judges nothing.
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
NETWORK_INTERFACES = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Resource": "*", "Action": [
        "ec2:CreateNetworkInterface", "ec2:DescribeNetworkInterfaces",
        "ec2:DeleteNetworkInterface", "ec2:AssignPrivateIpAddresses",
        "ec2:UnassignPrivateIpAddresses"]}],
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


def _insync(ctx, r53, change_id, what):
    _until(ctx, lambda: r53.get_change(Id=change_id)["ChangeInfo"]["Status"],
           lambda s: s == "INSYNC", f"{what} reaching INSYNC", budget_s=300)


def _home_vpc(ctx, ec2, cidr):
    """A VPC of the check's own, without subnets, that the private zone is created for."""
    vpc_id = ec2.create_vpc(
        CidrBlock=cidr,
        TagSpecifications=[{"ResourceType": "vpc", "Tags": [
            {"Key": "Name", "Value": ctx.unique_name("sim2real-r53pvt-home-")},
            {"Key": "sim2real", "Value": CHECK}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    # A private zone is associated only with a VPC whose DNS support and hostnames are both on.
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsSupport={"Value": True})
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsHostnames={"Value": True})
    return vpc_id


def _remove_zone(r53, zone_id):
    """Delete every record the zone holds besides its apex NS and SOA, then the zone."""
    extra = [s for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id)
             for s in page["ResourceRecordSets"] if s["Type"] not in ("NS", "SOA")]
    if extra:
        r53.change_resource_record_sets(
            HostedZoneId=zone_id,
            ChangeBatch={"Changes": [{"Action": "DELETE", "ResourceRecordSet": s} for s in extra]})
    r53.delete_hosted_zone(Id=zone_id)


def _vpc_ids(r53, zone_id):
    return sorted(v["VPCId"] for v in r53.get_hosted_zone(Id=zone_id).get("VPCs", []))


def _forwarder_in(ctx, subnet_ids, group_id):
    """A function in the given subnets whose role may only manage its network interfaces."""
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    role = ctx.unique_name("sim2real-r53pvt-role-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(ASSUME_BY_LAMBDA),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]

    def drop_role():
        for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
            iam.delete_role_policy(RoleName=role, PolicyName=policy)
        iam.delete_role(RoleName=role)

    ctx.on_cleanup(_teardown(drop_role, "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="vpc-interfaces",
                        PolicyDocument=json.dumps(NETWORK_INTERFACES))

    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("forward.py", FORWARDER)
    fn = ctx.unique_name("sim2real-r53pvt-fwd-")
    ctx.on_cleanup(lambda: _reap_log_group(ctx.client("logs"), f"/aws/lambda/{fn}"))
    for attempt in range(8):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.12", Handler="forward.handler", Role=role_arn,
                Code={"ZipFile": archive.getvalue()}, Timeout=20, MemorySize=128,
                VpcConfig={"SubnetIds": subnet_ids, "SecurityGroupIds": [group_id]},
                Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            # A role made moments ago is refused until IAM has propagated it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 7:
                raise
            time.sleep(2 + 2 * attempt)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 150})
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


def _resolve(ctx, lam, fn, server, name):
    """One recursion-desired A query for ``name`` asked of ``server`` from inside the VPC."""
    qid = secrets.randbits(16)
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in name.split(".")) + b"\0"
    query = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0) + qname + struct.pack(">HH", TYPE_A, 1)
    reply = None
    try:
        out = lam.invoke(FunctionName=fn, Payload=json.dumps(
            {"server": server, "message": base64.b64encode(query).decode()}).encode())
        body = json.loads(out["Payload"].read())
        assert "FunctionError" not in out, f"the forwarding function raised: {body!r}"
        assert "answer" in body, f"no reply came back for {name}: {body!r}"
        reply = base64.b64decode(body["answer"])
    finally:
        ctx.dns_exchange(query, reply, vantage="vpc", service="route53")
    rid, flags, qd, an, _ns, _ar = struct.unpack(">HHHHHH", reply[:12])
    assert rid == qid and flags & 0x8000, f"the reply (id {rid}, flags {flags:#06x}) does not answer query {qid}"
    pos = 12
    for _ in range(qd):
        pos = _owner(reply, pos)[1] + 4
    records = []
    for _ in range(an):
        owner, pos = _owner(reply, pos)
        rtype, _cls, ttl, size = struct.unpack(">HHIH", reply[pos:pos + 10])
        pos += 10
        data = reply[pos:pos + size]
        pos += size
        records.append((owner, rtype, str(ipaddress.IPv4Address(data)) if rtype == TYPE_A else data.hex(), ttl))
    return {"rcode": flags & 0x000F, "records": records}


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """A VPC's Resolver answers NXDOMAIN for a private zone's record while the VPC is not associated
    with the zone, serves the record once it is, and refuses a fresh name again after it is
    disassociated.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/hosted-zone-private-considerations.html
    """
    r53 = ctx.client("route53")
    ec2 = ctx.client("ec2")
    net = ctx.network()
    block = ipaddress.ip_network(net.cidr)
    resolver = str(block.network_address + 2)

    home = _home_vpc(ctx, ec2, net.cidr)
    apex = ctx.unique_name("sim2real-r53pvt-").lower().replace("_", "-") + ".example.test"
    made = r53.create_hosted_zone(
        Name=apex, CallerReference=ctx.unique_name("sim2real-r53pvt-ref-"),
        VPC={"VPCRegion": ctx.region, "VPCId": home},
        HostedZoneConfig={"PrivateZone": True, "Comment": "sim2real private zone visibility"})
    zone_id = made["HostedZone"]["Id"].rsplit("/", 1)[-1]
    ctx.on_cleanup(_teardown(lambda: _remove_zone(r53, zone_id), "NoSuchHostedZone"))
    assert ZONE_ID.match(zone_id), f"the created zone id has an unexpected shape: {len(zone_id)} chars"
    assert made["HostedZone"]["Config"]["PrivateZone"] is True, (
        f"the zone was created with PrivateZone {made['HostedZone']['Config'].get('PrivateZone')!r}")
    r53.change_tags_for_resource(ResourceType="hostedzone", ResourceId=zone_id,
                                 AddTags=[{"Key": "sim2real", "Value": CHECK}])

    names = {step: f"{step}.{apex}" for step in ("unjoined", "joined", "departed")}
    values = {step: str(block.network_address + 40 + i) for i, step in enumerate(names)}
    batch = r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": [
        {"Action": "CREATE", "ResourceRecordSet": {
            "Name": names[s], "Type": "A", "TTL": RECORD_TTL, "ResourceRecords": [{"Value": values[s]}]}}
        for s in names]})
    _insync(ctx, r53, batch["ChangeInfo"]["Id"], "the record batch")
    assert _vpc_ids(r53, zone_id) == [home], "the zone must start associated with its home VPC alone"

    lam, fn = _forwarder_in(ctx, net.subnet_ids[:2], net.security_group_id)

    outside = _resolve(ctx, lam, fn, resolver, names["unjoined"])
    assert (outside["rcode"], outside["records"]) == (NXDOMAIN, []), (
        f"a VPC not associated with the private zone resolved {names['unjoined']} to {outside!r}; "
        f"expected NXDOMAIN with no records")

    joined = r53.associate_vpc_with_hosted_zone(
        HostedZoneId=zone_id, VPC={"VPCRegion": ctx.region, "VPCId": net.vpc_id},
        Comment="sim2real resolver vantage")
    ctx.on_cleanup(_teardown(
        lambda: r53.disassociate_vpc_from_hosted_zone(
            HostedZoneId=zone_id, VPC={"VPCRegion": ctx.region, "VPCId": net.vpc_id}),
        "VPCAssociationNotFound", "NoSuchHostedZone"))
    _insync(ctx, r53, joined["ChangeInfo"]["Id"], "the association")
    assert _vpc_ids(r53, zone_id) == sorted([home, net.vpc_id]), (
        "after the association the zone must list exactly its home VPC and the resolving VPC")

    inside = _until(ctx, lambda: _resolve(ctx, lam, fn, resolver, names["joined"]),
                    lambda r: r["rcode"] != NXDOMAIN, f"the associated VPC answering {names['joined']}", budget_s=420)
    served = [(owner, rtype, value) for owner, rtype, value, _ttl in inside["records"]]
    assert inside["rcode"] == NOERROR and served == [(names["joined"], TYPE_A, values["joined"])], (
        f"the associated VPC must answer {names['joined']} with its one private A record, got {inside!r}")
    assert all(0 < ttl <= RECORD_TTL for *_x, ttl in inside["records"]), (
        f"the answer's TTL exceeds the record's {RECORD_TTL}: {inside['records']!r}")

    left = r53.disassociate_vpc_from_hosted_zone(
        HostedZoneId=zone_id, VPC={"VPCRegion": ctx.region, "VPCId": net.vpc_id})
    _insync(ctx, r53, left["ChangeInfo"]["Id"], "the disassociation")
    assert _vpc_ids(r53, zone_id) == [home], "after the disassociation the zone must list its home VPC alone"

    after = _until(ctx, lambda: _resolve(ctx, lam, fn, resolver, names["departed"]),
                   lambda r: r["rcode"] != NOERROR, f"the departed VPC refusing {names['departed']}", budget_s=360)
    assert (after["rcode"], after["records"]) == (NXDOMAIN, []), (
        f"once disassociated the VPC resolved {names['departed']} to {after!r}; expected NXDOMAIN")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
