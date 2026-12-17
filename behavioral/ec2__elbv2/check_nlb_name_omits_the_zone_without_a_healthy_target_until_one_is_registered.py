"""nlb-name-omits-the-zone-without-a-healthy-target-until-one-is-registered."""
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

CHECK = "nlb-name-omits-the-zone-without-a-healthy-target-until-one-is-registered"
GROUP = "target-health"
SERVICES = ["ec2", "elbv2"]

_NET = "10.88.0.0/16"
_ZONE_CIDRS = ("10.88.40.0/24", "10.88.50.0/24")
_PORT = 8080
_INSTANCE_TYPE = "t3.micro"
_USER_DATA = f"""#!/bin/bash
mkdir -p /srv/probe
echo alive > /srv/probe/index.html
systemd-run --unit=probe-web python3 -m http.server {_PORT} --bind 0.0.0.0 --directory /srv/probe
"""
_TRUST = json.dumps({"Version": "2012-10-17", "Statement": [{
    "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
    "Action": "sts:AssumeRole"}]})

# Forwards one DNS message over TCP to the function's own resolver and returns the raw reply.
_RELAY = r'''
import base64
import socket


def _nameserver():
    with open("/etc/resolv.conf") as conf:
        for line in conf:
            parts = line.split()
            if len(parts) > 1 and parts[0] == "nameserver":
                return parts[1]
    return None


def _take(sock, n):
    buf = b""
    while len(buf) < n:
        part = sock.recv(n - len(buf))
        if not part:
            break
        buf += part
    return buf


def handler(event, context):
    server = _nameserver()
    if server is None:
        return {"error": "no nameserver in resolv.conf"}
    msg = base64.b64decode(event["query"])
    try:
        with socket.create_connection((server, 53), timeout=5) as sock:
            sock.sendall(len(msg).to_bytes(2, "big") + msg)
            size = int.from_bytes(_take(sock, 2), "big")
            return {"reply": base64.b64encode(_take(sock, size)).decode()}
    except OSError as exc:
        return {"error": type(exc).__name__}
'''


def _tagged(kind: str, name: str) -> list:
    return [{"ResourceType": kind,
             "Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}]}]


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
                    budget_s: float = 120.0) -> None:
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
                raise AssertionError(f"log group {name} still present after {budget_s}s")
            time.sleep(interval_s)


def _wait_for(read, done, what: str, *, budget_s: float, pause_s: float = 2.0):
    """Read until ``done(value)``; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    value = None
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        # poll-interval: a resolver caches the name's answer for its TTL, so name reads are spaced
        time.sleep(pause_s)


def _after_dependents(call, *, attempts: int = 10):
    """Run ``call`` once the interfaces a deleted balancer, instance or function held are gone."""
    pause = 2.0
    for attempt in range(attempts):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DependencyViolation" or attempt == attempts - 1:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    return None


def _two_zones(ec2) -> list:
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_INSTANCE_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert len(zones) >= 2, f"need two available zones offering {_INSTANCE_TYPE}; got {zones!r}"
    return zones[:2]


def _amazon_linux(ec2) -> str:
    images = ec2.describe_images(
        Owners=["amazon"],
        Filters=[{"Name": "name", "Values": ["al2023-ami-2023.*-kernel-6.1-x86_64"]},
                 {"Name": "state", "Values": ["available"]},
                 {"Name": "architecture", "Values": ["x86_64"]}])["Images"]
    assert images, "no available Amazon Linux 2023 x86_64 image owned by amazon"
    return max(images, key=lambda i: i["CreationDate"])["ImageId"]


def _terminate(ec2, instance_id: str) -> None:
    ec2.terminate_instances(InstanceIds=[instance_id])
    ec2.get_waiter("instance_terminated").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 150})


def _remove_balancer(elb, ec2, arn: str, vpc: str) -> None:
    elb.delete_load_balancer(LoadBalancerArn=arn)
    marker = "ELB " + arn.split(":loadbalancer/", 1)[1]
    _wait_for(lambda: ec2.describe_network_interfaces(Filters=[
        {"Name": "vpc-id", "Values": [vpc]},
        {"Name": "description", "Values": [marker]}])["NetworkInterfaces"],
        lambda n: not n, "balancer interfaces released", budget_s=420)


def _query_a(name: str, ident: int) -> bytes:
    labels = b"".join(bytes([len(p)]) + p.encode() for p in name.rstrip(".").split("."))
    return struct.pack(">HHHHHH", ident, 0x0100, 1, 0, 0, 0) + labels + b"\x00" + struct.pack(
        ">HH", 1, 1)


def _skip_name(msg: bytes, at: int) -> int:
    while True:
        size = msg[at]
        if size & 0xC0 == 0xC0:
            return at + 2
        if size == 0:
            return at + 1
        at += 1 + size


def _a_records(msg: bytes) -> tuple:
    """``(rcode, {IPv4 strings})`` of the A records in a DNS reply's answer section."""
    _, flags, qd, an, _, _ = struct.unpack(">HHHHHH", msg[:12])
    at = 12
    for _ in range(qd):
        at = _skip_name(msg, at) + 4
    found = set()
    for _ in range(an):
        at = _skip_name(msg, at)
        rtype, _, _, rdlen = struct.unpack(">HHIH", msg[at:at + 10])
        at += 10
        if rtype == 1 and rdlen == 4:
            found.add(".".join(str(b) for b in msg[at:at + 4]))
        at += rdlen
    return flags & 0x000F, found


def _resolve(ctx, lam, fn: str, name: str, ident: int) -> set:
    """Send one A query for ``name`` through the relay; the exchange is logged either way."""
    query = _query_a(name, ident)
    reply = None
    try:
        out = json.loads(lam.invoke(FunctionName=fn, Payload=json.dumps(
            {"query": base64.b64encode(query).decode()}))["Payload"].read())
        assert "reply" in out, f"the relay returned no DNS reply: {out!r}"
        reply = base64.b64decode(out["reply"])
    finally:
        ctx.dns_exchange(query, reply, vantage="function", service="elbv2")
    rcode, found = _a_records(reply)
    assert rcode == 0, f"resolving the balancer name answered RCODE {rcode}"
    return found


def _healthy(elb, tg_arn: str, instance_id: str) -> bool:
    rows = elb.describe_target_health(TargetGroupArn=tg_arn, Targets=[
        {"Id": instance_id, "Port": _PORT}])["TargetHealthDescriptions"]
    return [r["TargetHealth"]["State"] for r in rows] == ["healthy"]


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An NLB's name stops answering the node address of an enabled zone with no healthy target
    while the other zone's target is healthy, and answers it again once that zone has one.

    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/network/target-group-health-checks.html
    """
    ec2 = ctx.client("ec2")
    elb = ctx.client("elbv2")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    name = ctx.unique_name("sim2real-xsvc-nz-")[:32].rstrip("-")

    vpc = ec2.create_vpc(CidrBlock=_NET, TagSpecifications=_tagged("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: _after_dependents(lambda: ec2.delete_vpc(VpcId=vpc)),
                             "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc), f"create_vpc returned id {vpc!r}"
    subnets = []
    for zone, cidr in zip(_two_zones(ec2), _ZONE_CIDRS):
        sid = ec2.create_subnet(VpcId=vpc, CidrBlock=cidr, AvailabilityZone=zone,
                                TagSpecifications=_tagged("subnet", name))["Subnet"]["SubnetId"]
        ctx.on_cleanup(_teardown(
            lambda s=sid: _after_dependents(lambda: ec2.delete_subnet(SubnetId=s)),
            "InvalidSubnetID.NotFound"))
        assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", sid), f"create_subnet returned id {sid!r}"
        subnets.append(sid)
    sg = ec2.create_security_group(
        GroupName=name, Description="sim2real zonal health targets", VpcId=vpc,
        TagSpecifications=_tagged("security-group", name))["GroupId"]
    ctx.on_cleanup(_teardown(
        lambda: _after_dependents(lambda: ec2.delete_security_group(GroupId=sg)),
        "InvalidGroup.NotFound"))
    assert re.fullmatch(r"sg-[0-9a-f]{8,17}", sg), f"create_security_group returned id {sg!r}"
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": _PORT, "ToPort": _PORT, "IpRanges": [{"CidrIp": _NET}]}])

    tg_arn = elb.create_target_group(
        Name=name, Protocol="TCP", Port=_PORT, VpcId=vpc, TargetType="instance",
        HealthCheckProtocol="TCP", HealthCheckIntervalSeconds=10,
        HealthyThresholdCount=2, UnhealthyThresholdCount=2,
        Tags=[{"Key": "sim2real", "Value": CHECK}])["TargetGroups"][0]["TargetGroupArn"]
    ctx.on_cleanup(_teardown(lambda: elb.delete_target_group(TargetGroupArn=tg_arn),
                             "TargetGroupNotFound"))
    assert re.fullmatch(
        rf"arn:[^:]+:elasticloadbalancing:{re.escape(ctx.region)}:{ctx.account}:"
        rf"targetgroup/{re.escape(name)}/[0-9a-f]{{16}}",
        tg_arn), f"create_target_group returned ARN {tg_arn!r}"
    lb = elb.create_load_balancer(
        Name=name, Type="network", Scheme="internal", Subnets=subnets,
        Tags=[{"Key": "sim2real", "Value": CHECK}])["LoadBalancers"][0]
    lb_arn, dns_name = lb["LoadBalancerArn"], lb["DNSName"]
    ctx.on_cleanup(_teardown(lambda: _remove_balancer(elb, ec2, lb_arn, vpc),
                             "LoadBalancerNotFound"))
    lb_id = re.fullmatch(
        rf"arn:[^:]+:elasticloadbalancing:{re.escape(ctx.region)}:{ctx.account}:"
        rf"loadbalancer/(net/{re.escape(name)}/[0-9a-f]{{16}})",
        lb_arn)
    assert lb_id, f"create_load_balancer returned ARN {lb_arn!r}"
    assert dns_name.startswith(f"{name}-"), (
        f"balancer DNS name {dns_name!r} does not start with its name {name!r}")
    listener = elb.create_listener(
        LoadBalancerArn=lb_arn, Protocol="TCP", Port=80,
        DefaultActions=[{"Type": "forward", "TargetGroupArn": tg_arn}])["Listeners"][0]
    ctx.on_cleanup(_teardown(lambda: elb.delete_listener(ListenerArn=listener["ListenerArn"]),
                             "ListenerNotFound"))
    assert re.fullmatch(
        rf"arn:[^:]+:elasticloadbalancing:{re.escape(ctx.region)}:{ctx.account}:"
        rf"listener/{re.escape(lb_id[1])}/[0-9a-f]{{16}}",
        listener["ListenerArn"]), f"create_listener returned ARN {listener['ListenerArn']!r}"

    ami = _amazon_linux(ec2)
    instances = []
    for sid in subnets:
        iid = ec2.run_instances(
            ImageId=ami, InstanceType=_INSTANCE_TYPE, MinCount=1, MaxCount=1, SubnetId=sid,
            SecurityGroupIds=[sg], UserData=_USER_DATA, MetadataOptions={"HttpTokens": "required"},
            TagSpecifications=_tagged("instance", name))["Instances"][0]["InstanceId"]
        ctx.on_cleanup(_teardown(lambda i=iid: _terminate(ec2, i), "InvalidInstanceID.NotFound"))
        assert re.fullmatch(r"i-[0-9a-f]{8,17}", iid), f"run_instances returned id {iid!r}"
        instances.append(iid)

    role_arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=_TRUST,
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(name)}", role_arn), (
        f"create_role returned ARN {role_arn!r}")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w") as zf:
        zf.writestr("relay.py", _RELAY)
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="relay.handler",
                Code={"ZipFile": blob.getvalue()}, Timeout=15, Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            # A new role is not assumable by Lambda until it propagates.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    node = {}
    for sid in subnets:
        enis = _wait_for(lambda s=sid: ec2.describe_network_interfaces(Filters=[
            {"Name": "subnet-id", "Values": [s]},
            {"Name": "description",
             "Values": ["ELB " + lb_arn.split(":loadbalancer/", 1)[1]]}])["NetworkInterfaces"],
            lambda n: len(n) == 1, "one balancer interface per subnet", budget_s=420)
        node[sid] = enis[0]["PrivateIpAddress"]
    assert len(set(node.values())) == 2, f"the two zones' nodes share an address: {node!r}"
    _wait_for(lambda: elb.describe_load_balancers(LoadBalancerArns=[lb_arn])["LoadBalancers"][0]
              ["State"]["Code"], lambda s: s == "active", "balancer active", budget_s=600)

    ec2.get_waiter("instance_running").wait(
        InstanceIds=instances, WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    first, second = instances
    elb.register_targets(TargetGroupArn=tg_arn, Targets=[{"Id": first, "Port": _PORT}])
    _wait_for(lambda: _healthy(elb, tg_arn, first), bool, "first-zone target healthy",
              budget_s=600)

    ident = iter(range(1, 200))
    only_first = {node[subnets[0]]}
    seen = _wait_for(lambda: _resolve(ctx, lam, name, dns_name, next(ident)),
                     lambda ips: ips == only_first,
                     "name answering only the zone with a healthy target", budget_s=420,
                     pause_s=15.0)
    assert node[subnets[1]] not in seen, f"the empty zone's node still answers: {sorted(seen)!r}"

    elb.register_targets(TargetGroupArn=tg_arn, Targets=[{"Id": second, "Port": _PORT}])
    _wait_for(lambda: _healthy(elb, tg_arn, second), bool, "second-zone target healthy",
              budget_s=600)
    both = set(node.values())
    seen = _wait_for(lambda: _resolve(ctx, lam, name, dns_name, next(ident)),
                     lambda ips: ips == both, "name answering both zones' nodes", budget_s=420,
                     pause_s=15.0)
    assert seen == both, f"name answers {sorted(seen)!r}, expected both node addresses"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
