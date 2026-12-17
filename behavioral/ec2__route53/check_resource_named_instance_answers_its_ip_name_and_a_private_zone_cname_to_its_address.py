"""resource-named-instance-answers-its-ip-name-and-a-private-zone-cname-to-its-address."""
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

CHECK = "resource-named-instance-answers-its-ip-name-and-a-private-zone-cname-to-its-address"
GROUP = "instance-hostnames"
SERVICES = ["ec2", "route53"]

_INSTANCE_TYPE = "t3.micro"
_IMAGE = "resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"

# Carries one DNS message to a server over TCP 53 and returns the reply bytes; never decodes them.
_FORWARDER = r'''
import base64
import socket
import struct


def _exact(sock, size):
    data = b""
    while len(data) < size:
        part = sock.recv(size - len(data))
        if not part:
            raise ConnectionError("closed after %d of %d bytes" % (len(data), size))
        data += part
    return data


def handler(event, context):
    try:
        message = base64.b64decode(event["message"])
        with socket.create_connection((event["to"], 53), timeout=5) as sock:
            sock.sendall(struct.pack("!H", len(message)) + message)
            size = struct.unpack("!H", _exact(sock, 2))[0]
            return {"answer": base64.b64encode(_exact(sock, size)).decode()}
    except Exception as exc:
        return {"failure": "%s: %s" % (type(exc).__name__, exc)}
'''

_NETWORK_INTERFACE_ACTIONS = {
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


def _settle(read, done, *, what, budget_s=300.0):
    """Repeat ``read`` until ``done(value)``; raise with the last value past the budget."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s}s; last read {value!r}")
        time.sleep(2.0)


def _a_query(name, qid):
    """A recursive (RD set) query for the A record of ``name``."""
    wire_name = b"".join(bytes([len(x)]) + x.encode() for x in name.rstrip(".").split("."))
    return struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0) + wire_name + b"\x00\x00\x01\x00\x01"


def _name_at(msg, pos):
    """(dotted name, offset after it), following compression pointers."""
    labels, end = [], None
    while True:
        size = msg[pos]
        if size & 0xC0 == 0xC0:
            if end is None:
                end = pos + 2
            pos = struct.unpack("!H", msg[pos:pos + 2])[0] & 0x3FFF
            continue
        if size == 0:
            return ".".join(labels) + ".", (end if end is not None else pos + 1)
        labels.append(msg[pos + 1:pos + 1 + size].decode())
        pos += 1 + size


def _answers(msg, qid):
    """(rcode, [(owner, type, value)]) of the reply, after checking it answers query ``qid``."""
    rid, flags, qdcount, ancount = struct.unpack("!HHHH", msg[:8])
    assert (rid, bool(flags & 0x8000)) == (qid, True), (
        f"reply id {rid:#06x} flags {flags:#06x} does not answer query {qid:#06x}"
    )
    pos = 12
    for _ in range(qdcount):
        pos = _name_at(msg, pos)[1] + 4
    out = []
    for _ in range(ancount):
        owner, pos = _name_at(msg, pos)
        rtype, _klass, _ttl, rdlen = struct.unpack("!HHIH", msg[pos:pos + 10])
        pos += 10
        if rtype == 1:
            value = str(ipaddress.IPv4Address(msg[pos:pos + rdlen]))
        elif rtype == 5:
            value = _name_at(msg, pos)[0]
        else:
            value = msg[pos:pos + rdlen].hex()
        out.append((owner.lower(), rtype, value.lower()))
        pos += rdlen
    return flags & 0x000F, out


def _resolve(ctx, lam, fn, server, name, qid):
    """Ask ``server`` for A ``name`` through the in-VPC function, logging the exchange."""
    query, reply = _a_query(name, qid), None
    try:
        out = json.loads(lam.invoke(FunctionName=fn, Payload=json.dumps({
            "to": server, "message": base64.b64encode(query).decode()}))["Payload"].read())
        assert "answer" in out, f"the function could not exchange with {server}: {out!r}"
        reply = base64.b64decode(out["answer"])
    finally:
        ctx.dns_exchange(query, reply, vantage="vpc", service="ec2")
    return _answers(reply, qid)


def _function_zip():
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("forwarder.py", _FORWARDER)
    return raw.getvalue()


def _remove_role(iam, role):
    iam.delete_role_policy(RoleName=role, PolicyName="network-interfaces")
    iam.delete_role(RoleName=role)


def _remove_zone(r53, zone_id):
    """Delete every record the check added, then the zone."""
    added = [r for page in r53.get_paginator("list_resource_record_sets").paginate(
        HostedZoneId=zone_id) for r in page["ResourceRecordSets"] if r["Type"] not in ("NS", "SOA")]
    if added:
        r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": [
            {"Action": "DELETE", "ResourceRecordSet": r} for r in added]})
    r53.delete_hosted_zone(Id=zone_id)


def _zone_visible(ctx, lam, fn, resolver, ready):
    """Poll fresh names under the ``*.ready`` wildcard until the Resolver serves the private zone.

    Each attempt asks a name never asked before, so no cached negative answer is read back.
    """
    seen = []
    for attempt in range(25):
        rcode, records = _resolve(ctx, lam, fn, resolver, f"n{attempt}.{ready}", 0x6100 + attempt)
        if rcode == 0 and records:
            return
        seen.append(rcode)
        time.sleep(2.0)
    raise AssertionError(f"the private zone never answered from the VPC; rcodes {seen!r}")


def _answer_settles(ctx, lam, fn, resolver, name, expected, qid_base, budget_s=120.0):
    """Ask for ``name`` with a fresh query id each time until ``expected`` is the answer.

    Raises with the last answer past the budget, so the caller asserts the terminal value.
    """
    left = ctx.time_left()
    left = 900.0 if left is None else left
    budget_s = min(budget_s, max(left - 120.0, 10.0))
    deadline, asked = time.monotonic() + budget_s, 0
    while True:
        got = _resolve(ctx, lam, fn, resolver, name, qid_base + asked)
        asked += 1
        if got == expected or time.monotonic() > deadline:
            return got
        time.sleep(2.0)


def _vpc_function(ctx, net, zone):
    """A function in the run network's subnets that forwards DNS messages; returns it Active."""
    iam, lam = ctx.client("iam"), ctx.client("lambda")
    fn = ctx.unique_name("sim2real-xsvc-rbn")[:64]
    role_arn = iam.create_role(RoleName=fn, AssumeRolePolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "sts:AssumeRole",
            "Principal": {"Service": "lambda.amazonaws.com"}}]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(fn)}", role_arn), (
        f"CreateRole returned an ARN {role_arn!r} not of the form arn:<partition>:iam::"
        "<account>:role/<name>"
    )
    ctx.on_cleanup(_teardown(lambda: _remove_role(iam, fn), "NoSuchEntity"))
    iam.put_role_policy(RoleName=fn, PolicyName="network-interfaces",
                        PolicyDocument=json.dumps(_NETWORK_INTERFACE_ACTIONS))
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn,
                Handler="forwarder.handler", Code={"ZipFile": _function_zip()}, Timeout=20,
                MemorySize=128, Tags={"sim2real": CHECK},
                VpcConfig={"SubnetIds": [net.subnets[zone]],
                           "SecurityGroupIds": [net.security_group_id]})
            break
        except ClientError as exc:
            # IAM has not yet made the new role assumable with its network-interface actions.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    cfg = _settle(lambda: lam.get_function_configuration(FunctionName=fn),
                  lambda c: c["State"] in ("Active", "Failed"), what=f"function {fn} settled",
                  budget_s=420.0)
    assert cfg["State"] == "Active", f"the function is {cfg['State']!r}: {cfg.get('StateReason')!r}"
    return lam, fn


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An instance launched with resource-name hostnames still gets a private IPv4 address whose IP
    name resolves to it, and a private-zone CNAME to its resource name resolves to the same address.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/hostname-types.html
    """
    ec2 = ctx.client("ec2")
    r53 = ctx.client("route53")
    net = ctx.network()
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_INSTANCE_TYPE]}])["InstanceTypeOfferings"]}
    zones = [z for z in net.availability_zones if z in offered]
    assert zones, f"no zone of the run network offers {_INSTANCE_TYPE}: {sorted(offered)!r}"
    zone = zones[0]
    subnet = ec2.describe_subnets(SubnetIds=[net.subnets[zone]])["Subnets"][0]
    resolver = str(ipaddress.ip_network(
        ec2.describe_vpcs(VpcIds=[net.vpc_id])["Vpcs"][0]["CidrBlock"]).network_address + 2)

    label = ctx.unique_name("sim2real-xsvc-rbn")
    marks = [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": label}]
    launched = ec2.run_instances(
        ImageId=_IMAGE, InstanceType=_INSTANCE_TYPE, MinCount=1, MaxCount=1,
        NetworkInterfaces=[{"DeviceIndex": 0, "SubnetId": subnet["SubnetId"],
                            "Groups": [net.security_group_id], "AssociatePublicIpAddress": False}],
        PrivateDnsNameOptions={"HostnameType": "resource-name",
                               "EnableResourceNameDnsARecord": True,
                               "EnableResourceNameDnsAAAARecord": False},
        MetadataOptions={"HttpTokens": "required"},
        TagSpecifications=[{"ResourceType": kind, "Tags": marks}
                           for kind in ("instance", "volume", "network-interface")],
    )["Instances"][0]
    instance_id = launched["InstanceId"]
    ctx.on_cleanup(_teardown(lambda i=instance_id: ec2.terminate_instances(InstanceIds=[i]),
                             "InvalidInstanceID.NotFound"))
    assert instance_id.startswith("i-"), f"RunInstances returned instance id {instance_id!r}"

    def read_instance():
        try:
            return ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]
        except ClientError as exc:
            # A just-launched id can be unknown to DescribeInstances for a moment.
            if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
                return None
            raise

    instance = _settle(read_instance,
                       lambda i: i is not None and i["State"]["Name"] in ("running", "terminated"),
                       what=f"{instance_id} running")
    assert instance["State"]["Name"] == "running", f"{instance_id} is {instance['State']!r}"
    address = instance["PrivateIpAddress"]
    assert ipaddress.IPv4Address(address) in ipaddress.ip_network(subnet["CidrBlock"]), (
        f"private address {address!r} is outside the subnet's {subnet['CidrBlock']!r}"
    )
    assert instance["PrivateDnsNameOptions"]["HostnameType"] == "resource-name", (
        f"hostname options read back as {instance['PrivateDnsNameOptions']!r}"
    )
    resource_name = instance["PrivateDnsName"].lower()
    head, _, suffix = resource_name.partition(".")
    assert head == instance_id and suffix, (
        f"a resource-name instance's private DNS name {resource_name!r} does not start with "
        f"its own id {instance_id!r}"
    )
    ip_name = f"ip-{address.replace('.', '-')}.{suffix}"

    zone_name = f"{ctx.unique_name('rbn').lower()}.example.test"
    alias = f"app.{zone_name}."
    hosted = r53.create_hosted_zone(
        Name=zone_name, CallerReference=str(uuid.uuid4()),
        VPC={"VPCRegion": ctx.region, "VPCId": net.vpc_id},
        HostedZoneConfig={"Comment": "sim2real private zone", "PrivateZone": True})["HostedZone"]
    assert re.fullmatch(r"/hostedzone/Z[A-Z0-9]+", hosted["Id"]), (
        f"CreateHostedZone returned zone id {hosted['Id']!r}, not /hostedzone/Z..."
    )
    zone_id = hosted["Id"].split("/")[-1]
    ctx.on_cleanup(_teardown(lambda: _remove_zone(r53, zone_id), "NoSuchHostedZone"))
    change = r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": [{
        "Action": "CREATE", "ResourceRecordSet": {
            "Name": alias, "Type": "CNAME", "TTL": 60,
            "ResourceRecords": [{"Value": resource_name}]}}, {
        "Action": "CREATE", "ResourceRecordSet": {
            "Name": f"*.ready.{zone_name}.", "Type": "A", "TTL": 60,
            "ResourceRecords": [{"Value": "198.51.100.40"}]}}]})["ChangeInfo"]["Id"]
    assert re.fullmatch(r"/change/C[A-Z0-9]+", change), (
        f"ChangeResourceRecordSets returned change id {change!r}, not /change/C..."
    )
    _settle(lambda: r53.get_change(Id=change)["ChangeInfo"]["Status"], lambda s: s == "INSYNC",
            what="the record changes INSYNC")

    lam, fn = _vpc_function(ctx, net, zone)
    _zone_visible(ctx, lam, fn, resolver, f"ready.{zone_name}")

    want = (0, [(f"{ip_name}.", 1, address)])
    got = _answer_settles(ctx, lam, fn, resolver, ip_name, want, 0x6200)
    assert got == want, (
        f"the IP name answered rcode {got[0]} with {got[1]!r}, not the instance's {address}"
    )
    want = (0, [(f"{resource_name}.", 1, address)])
    got = _answer_settles(ctx, lam, fn, resolver, resource_name, want, 0x6300)
    assert got == want, (
        f"the resource name answered rcode {got[0]} with {got[1]!r}, not {address}"
    )
    want = (0, [(alias, 5, f"{resource_name}."), (f"{resource_name}.", 1, address)])
    got = _answer_settles(ctx, lam, fn, resolver, alias, want, 0x6400)
    assert got == want, (
        f"the private-zone CNAME answered rcode {got[0]} with {got[1]!r}, not a CNAME to the "
        f"resource name followed by its address {address}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
