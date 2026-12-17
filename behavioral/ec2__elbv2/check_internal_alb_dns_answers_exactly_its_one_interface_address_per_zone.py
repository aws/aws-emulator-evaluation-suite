"""internal-alb-dns-answers-exactly-its-one-interface-address-per-zone."""
from __future__ import annotations

import base64
import io
import json
import struct
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "internal-alb-dns-answers-exactly-its-one-interface-address-per-zone"
GROUP = "load-balancer-addressing"
SERVICES = ["ec2", "elbv2"]

_LAMBDA_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})

# A relay: sends one DNS message over TCP to the function's own resolver and returns the reply.
_RELAY = '''
import base64, socket, struct

def _resolver():
    with open("/etc/resolv.conf") as fh:
        for line in fh:
            parts = line.split()
            if len(parts) >= 2 and parts[0] == "nameserver":
                return parts[1]
    return None

def handler(event, context):
    server = _resolver()
    if server is None:
        return {"error": "no nameserver in resolv.conf"}
    query = base64.b64decode(event["query"])
    try:
        with socket.create_connection((server, 53), timeout=5) as sock:
            sock.sendall(struct.pack(">H", len(query)) + query)
            data = b""
            while len(data) < 2:
                chunk = sock.recv(2 - len(data))
                if not chunk:
                    return {"error": "connection closed before the length prefix"}
                data += chunk
            size = struct.unpack(">H", data)[0]
            body = b""
            while len(body) < size:
                chunk = sock.recv(size - len(body))
                if not chunk:
                    return {"error": "connection closed mid-reply"}
                body += chunk
        return {"reply": base64.b64encode(body).decode()}
    except OSError as exc:
        return {"error": repr(exc)}
'''


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(read, done, what, budget_s):
    """Poll ``read()`` with a backoff from 2 s until ``done(value)``; raise naming the last value."""
    deadline = time.monotonic() + budget_s
    pause, last = 2.0, None
    while True:
        last = read()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {last!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _reap_log_group(logs, name, *, reads=3, interval_s=2.0, budget_s=120.0):
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            _teardown(lambda: logs.delete_log_group(logGroupName=name),
                      "ResourceNotFoundException")()
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} still present after {budget_s}s")
            time.sleep(interval_s)


def _query_a(name, qid):
    """A DNS query message for the A records of ``name``, recursion desired."""
    header = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    labels = b"".join(bytes([len(p)]) + p.encode() for p in name.rstrip(".").split("."))
    return header + labels + b"\x00" + struct.pack(">HH", 1, 1)


def _skip_name(msg, off):
    """Offset just past the (possibly compressed) name starting at ``off``."""
    while True:
        length = msg[off]
        if length == 0:
            return off + 1
        if length & 0xC0 == 0xC0:
            return off + 2
        off += 1 + length


def _answers_a(msg, qid):
    """``(rcode, sorted A addresses in the answer section)`` of a DNS reply to query ``qid``."""
    rid, flags, qd, an, _ns, _ar = struct.unpack(">HHHHHH", msg[:12])
    assert rid == qid, f"reply id {rid} does not match query id {qid}"
    assert flags & 0x8000, f"reply flags {flags:#06x} do not mark a response"
    off = 12
    for _ in range(qd):
        off = _skip_name(msg, off) + 4
    found = []
    for _ in range(an):
        off = _skip_name(msg, off)
        rtype, _rclass, _ttl, rdlen = struct.unpack(">HHIH", msg[off:off + 10])
        off += 10
        if rtype == 1 and rdlen == 4:
            found.append(".".join(str(b) for b in msg[off:off + 4]))
        off += rdlen
    return flags & 0x000F, sorted(found)


def _zip(source):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("relay.py", source)
    return buf.getvalue()


def _alb_enis(ec2, description):
    rows = []
    for page in ec2.get_paginator("describe_network_interfaces").paginate(
        Filters=[{"Name": "description", "Values": [description]}]
    ):
        rows.extend(page["NetworkInterfaces"])
    return rows


def _delete_alb(elbv2, ec2, arn, description):
    _teardown(lambda: elbv2.delete_load_balancer(LoadBalancerArn=arn), "LoadBalancerNotFound")()
    _until(lambda: _alb_enis(ec2, description), lambda r: r == [],
           "load balancer interfaces released", 900)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "plane:data", "dp:native")
def run(ctx) -> None:
    """An internal Application Load Balancer serving a target in each enabled zone holds one
    requester-managed interface in each zone's subnet, and its DNS name answers exactly their addresses.

    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/application/application-load-balancers.html
    """
    ec2 = ctx.client("ec2")
    elbv2 = ctx.client("elbv2")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    name = ctx.unique_name("sim2real-xsvc-")
    tag = [{"Key": "sim2real", "Value": CHECK}]
    ec2_tags = tag + [{"Key": "Name", "Value": name}]

    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert len(zones) >= 2, f"the region lists {zones!r}; an ALB needs two available zones"
    zones = zones[:2]

    vpc_id = ec2.create_vpc(CidrBlock="10.72.0.0/16", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": ec2_tags}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnet_by_zone = {}
    for i, zone in enumerate(zones):
        sid = ec2.create_subnet(VpcId=vpc_id, CidrBlock=f"10.72.{i + 1}.0/24", AvailabilityZone=zone,
                                TagSpecifications=[{"ResourceType": "subnet",
                                                    "Tags": ec2_tags}])["Subnet"]["SubnetId"]
        ctx.on_cleanup(_teardown(lambda s=sid: ec2.delete_subnet(SubnetId=s),
                                 "InvalidSubnetID.NotFound"))
        subnet_by_zone[zone] = sid
    sg_id = ec2.create_security_group(
        GroupName=name, Description="sim2real internal load balancer", VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": ec2_tags}])["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=sg_id),
                             "InvalidGroup.NotFound"))

    tg_arn = elbv2.create_target_group(
        Name=name, Protocol="HTTP", Port=80, VpcId=vpc_id, TargetType="ip", Tags=tag,
    )["TargetGroups"][0]["TargetGroupArn"]
    ctx.on_cleanup(_teardown(lambda: elbv2.delete_target_group(TargetGroupArn=tg_arn),
                             "TargetGroupNotFound"))
    # One registered address in each zone's subnet, so every enabled zone serves a target.
    targets = [{"Id": f"10.72.{i + 1}.10", "Port": 80} for i in range(len(zones))]
    elbv2.register_targets(TargetGroupArn=tg_arn, Targets=targets)

    lb = elbv2.create_load_balancer(
        Name=name, Type="application", Scheme="internal", IpAddressType="ipv4",
        Subnets=[subnet_by_zone[z] for z in zones], SecurityGroups=[sg_id], Tags=tag,
    )["LoadBalancers"][0]
    lb_arn = lb["LoadBalancerArn"]
    suffix = lb_arn.split(":loadbalancer/", 1)[-1]
    assert suffix.startswith(f"app/{name}/"), f"load balancer ARN has shape {lb_arn!r}"
    description = f"ELB {suffix}"
    ctx.on_cleanup(lambda: _delete_alb(elbv2, ec2, lb_arn, description), holds_earlier=True)
    dns_name = lb["DNSName"]
    assert dns_name.lower().startswith("internal-"), f"internal ALB DNS name is {dns_name!r}"

    listener_arn = elbv2.create_listener(
        LoadBalancerArn=lb_arn, Protocol="HTTP", Port=80,
        DefaultActions=[{"Type": "forward", "TargetGroupArn": tg_arn}], Tags=tag,
    )["Listeners"][0]["ListenerArn"]
    ctx.on_cleanup(_teardown(lambda: elbv2.delete_listener(ListenerArn=listener_arn),
                             "ListenerNotFound"))

    _until(lambda: elbv2.describe_load_balancers(LoadBalancerArns=[lb_arn])["LoadBalancers"][0]
           ["State"]["Code"], lambda s: s == "active", "load balancer active", 600)

    enis = _until(lambda: _alb_enis(ec2, description),
                  lambda r: len(r) >= len(zones) and all(e["Status"] == "in-use" for e in r),
                  "load balancer interfaces in use", 600)
    per_zone = sorted(e["AvailabilityZone"] for e in enis)
    assert per_zone == zones, f"interfaces sit in zones {per_zone!r}, expected one in each of {zones!r}"
    for eni in enis:
        assert eni["SubnetId"] == subnet_by_zone[eni["AvailabilityZone"]], (
            f"interface in {eni['AvailabilityZone']} is in subnet {eni['SubnetId']!r}, not the "
            f"load balancer's subnet for that zone")
        assert eni["VpcId"] == vpc_id and eni["RequesterManaged"] is True, (
            f"interface VPC {eni['VpcId']!r}, requester-managed {eni['RequesterManaged']!r}")
        assert [g["GroupId"] for g in eni["Groups"]] == [sg_id], (
            f"interface carries groups {eni['Groups']!r}, expected only the load balancer's")
    eni_ips = sorted(e["PrivateIpAddress"] for e in enis)

    role = iam.create_role(RoleName=name, AssumeRolePolicyDocument=_LAMBDA_TRUST,
                           Tags=tag)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    code = _zip(_RELAY)
    pause = 2.0
    for attempt in range(10):
        try:
            lam.create_function(FunctionName=name, Runtime="python3.13", Role=role,
                                Handler="relay.handler", Code={"ZipFile": code}, Timeout=15,
                                Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            # A new role is assumable by Lambda only after IAM propagates it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 1.5, 10.0)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    _until(lambda: lam.get_function_configuration(FunctionName=name)["State"],
           lambda s: s == "Active", "relay function active", 180)

    asked = {"n": 0}

    def resolve():
        asked["n"] += 1
        qid = 0x5A00 + asked["n"]
        query = _query_a(dns_name, qid)
        reply = None
        try:
            out = json.loads(lam.invoke(FunctionName=name, Payload=json.dumps(
                {"query": base64.b64encode(query).decode()}))["Payload"].read())
            if "reply" in out:
                reply = base64.b64decode(out["reply"])
        finally:
            ctx.dns_exchange(query, reply, vantage="function", service="elbv2")
        assert reply is not None, f"the relay sent no reply: {out!r}"
        return _answers_a(reply, qid)

    # The name is published once the nodes are provisioned; poll until it converges.
    rcode, answer = _until(resolve, lambda r: r == (0, eni_ips),
                           f"DNS answer equal to the interface addresses {eni_ips!r}", 420)
    assert rcode == 0, f"DNS rcode {rcode}"
    assert answer == eni_ips, (
        f"DNS answered {answer!r}; the load balancer's interfaces hold {eni_ips!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
