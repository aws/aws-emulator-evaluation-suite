"""zonal-shift-withdraws-the-shifted-zone-address-from-nlb-dns."""
from __future__ import annotations

import base64
import io
import ipaddress
import json
import re
import socket
import struct
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "zonal-shift-withdraws-the-shifted-zone-address-from-nlb-dns"
GROUP = "data-plane"
SERVICES = ["arc-zonal-shift"]

# Relays one DNS message over TCP to the function's own resolver and returns the reply bytes.
_RELAY = '''
import base64, socket, struct


def _nameserver():
    with open("/etc/resolv.conf") as fh:
        for line in fh:
            parts = line.split()
            if parts[:1] == ["nameserver"] and len(parts) > 1:
                return parts[1]
    return None


def handler(event, context):
    server = _nameserver()
    if server is None:
        return {"error": "no nameserver in resolv.conf"}
    msg = base64.b64decode(event["query"])
    try:
        with socket.create_connection((server, 53), timeout=5) as conn:
            conn.sendall(struct.pack("!H", len(msg)) + msg)
            head = b""
            while len(head) < 2:
                chunk = conn.recv(2 - len(head))
                if not chunk:
                    return {"error": "connection closed before the length prefix"}
                head += chunk
            size = struct.unpack("!H", head)[0]
            body = b""
            while len(body) < size:
                chunk = conn.recv(size - len(body))
                if not chunk:
                    return {"error": "connection closed mid-reply"}
                body += chunk
    except OSError as exc:
        return {"error": repr(exc)}
    return {"reply": base64.b64encode(body).decode()}
'''


_CIDR = "10.91.0.0/16"


def _tags(name):
    return [{"Key": "sim2real", "Value": name}]


def _wait_gone(read, budget_s):
    deadline = time.monotonic() + budget_s
    while read():
        if time.monotonic() > deadline:
            raise AssertionError(f"still present after {budget_s:.0f}s")
        time.sleep(2)


def _ignore(fn, *codes):
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


# ---- DNS message encoding ----

def _query(name, ident):
    labels = b"".join(bytes([len(p)]) + p.encode() for p in name.rstrip(".").split("."))
    return struct.pack("!HHHHHH", ident, 0x0100, 1, 0, 0, 0) + labels + b"\0" + struct.pack(
        "!HH", 1, 1)


def _skip_name(msg, pos):
    while True:
        size = msg[pos]
        if size & 0xC0 == 0xC0:
            return pos + 2
        if size == 0:
            return pos + 1
        pos += size + 1


def _a_records(msg, ident):
    """(rcode, sorted IPv4 answers) of a reply to the query numbered ``ident``."""
    rid, flags, qd, an = struct.unpack("!HHHH", msg[:8])
    assert rid == ident, f"reply id {rid} does not match query id {ident}"
    assert flags & 0x8000, f"message flags {flags:#06x} are not a response"
    pos = 12
    for _ in range(qd):
        pos = _skip_name(msg, pos) + 4
    found = []
    for _ in range(an):
        pos = _skip_name(msg, pos)
        rtype, _cls, _ttl, size = struct.unpack("!HHIH", msg[pos:pos + 10])
        pos += 10
        if rtype == 1 and size == 4:
            found.append(socket.inet_ntoa(msg[pos:pos + 4]))
        pos += size
    return flags & 0xF, sorted(found)


# ---- resources ----

def _network(ctx, ec2, name):
    zones = sorted(
        (z["ZoneName"], z["ZoneId"])
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
    )
    assert len(zones) >= 2, f"need two available zones in {ctx.region}, found {zones!r}"
    vpc = ec2.create_vpc(
        CidrBlock=_CIDR, TagSpecifications=[{"ResourceType": "vpc", "Tags": _tags(name)}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _ignore(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    subnets = []
    for idx, (zone, _zone_id) in enumerate(zones[:2]):
        sid = ec2.create_subnet(
            VpcId=vpc, CidrBlock=f"10.91.{idx * 16}.0/20", AvailabilityZone=zone,
            TagSpecifications=[{"ResourceType": "subnet", "Tags": _tags(name)}],
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(lambda s=sid: _drop_subnet(ec2, s))
        subnets.append(sid)
    return subnets, dict(zones[:2])


def _drop_subnet(ec2, subnet_id):
    flt = [{"Name": "subnet-id", "Values": [subnet_id]}]
    _wait_gone(lambda: ec2.describe_network_interfaces(Filters=flt)["NetworkInterfaces"], 600.0)
    _ignore(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound")


def _lb_present(elbv2, arn):
    try:
        elbv2.describe_load_balancers(LoadBalancerArns=[arn])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "LoadBalancerNotFound":
            return False
        raise
    return True


def _drop_lb(elbv2, arn):
    _ignore(lambda: elbv2.delete_load_balancer(LoadBalancerArn=arn), "LoadBalancerNotFound")
    _wait_gone(lambda: _lb_present(elbv2, arn), 300.0)


def _reap_log_group(logs, name, *, reads=3, interval_s=2.0, budget_s=120.0):
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            _ignore(lambda: logs.delete_log_group(logGroupName=name), "ResourceNotFoundException")
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} kept reappearing for {budget_s:.0f}s")
            time.sleep(interval_s)


def _relay_function(ctx, name):
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=_tags(name)
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _ignore(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    logs = ctx.client("logs")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("relay.py", _RELAY)
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn, Handler="relay.handler",
                Code={"ZipFile": buf.getvalue()}, Timeout=15, MemorySize=128,
                Tags={"sim2real": name},
            )
            break
        except ClientError as exc:
            # A new role is refused until IAM has propagated it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(lambda: _ignore(lambda: lam.delete_function(FunctionName=name),
                                   "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )
    return lam


def _resolve(ctx, lam, fn, host, ident):
    query = _query(host, ident)
    reply = None
    try:
        out = json.loads(lam.invoke(
            FunctionName=fn, Payload=json.dumps({"query": base64.b64encode(query).decode()})
        )["Payload"].read())
        assert "reply" in out, f"the relay could not reach its resolver: {out!r}"
        reply = base64.b64decode(out["reply"])
    finally:
        ctx.dns_exchange(query, reply, vantage="function", service="elbv2")
    return _a_records(reply, ident)


def _cancel_active(arc, lb):
    shifts = [
        s for page in arc.get_paginator("list_zonal_shifts").paginate(
            resourceIdentifier=lb, status="ACTIVE")
        for s in page["items"]
    ]
    for shift in shifts:
        _ignore(lambda sid=shift["zonalShiftId"]: arc.cancel_zonal_shift(zonalShiftId=sid),
                "ResourceNotFoundException")


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A zonal shift on an NLB withdraws the shifted zone's address from the load balancer's DNS
    answer, and cancelling the shift brings it back alongside the other zone's address.
    """
    ec2 = ctx.client("ec2")
    elbv2 = ctx.client("elbv2")
    arc = ctx.client("arc-zonal-shift")
    name = ctx.unique_name("sim2real-arcdns-")

    subnets, zone_ids = _network(ctx, ec2, name)
    lb_name = name[:32].rstrip("-")
    lb = elbv2.create_load_balancer(
        Name=lb_name, Subnets=subnets, Scheme="internal", Type="network",
        Tags=_tags(name),
    )["LoadBalancers"][0]
    arn, host = lb["LoadBalancerArn"], lb["DNSName"]
    ctx.on_cleanup(lambda: _drop_lb(elbv2, arn))
    region = re.escape(ctx.region)
    nlb_form = (
        rf"arn:aws:elasticloadbalancing:{region}:{ctx.account}:"
        rf"loadbalancer/net/{re.escape(lb_name)}/[0-9a-f]{{16}}"
    )
    assert re.fullmatch(nlb_form, arn), f"load balancer ARN has an unexpected form: {arn!r}"
    # The name's own labels; the domain suffix is the endpoint's and is not graded.
    host_form = rf"{re.escape(lb_name)}-[0-9a-f]+\.elb\.{region}\.[a-z0-9.-]+"
    assert re.fullmatch(host_form, host), f"load balancer DNS name has an unexpected form: {host!r}"
    elbv2.get_waiter("load_balancer_available").wait(
        LoadBalancerArns=[arn], WaiterConfig={"Delay": 2, "MaxAttempts": 300}
    )
    elbv2.modify_load_balancer_attributes(
        LoadBalancerArn=arn, Attributes=[{"Key": "zonal_shift.config.enabled", "Value": "true"}]
    )

    # The load balancer's address in each zone, keyed by zone id as ARC names zones.
    enis = ec2.describe_network_interfaces(
        Filters=[{"Name": "subnet-id", "Values": subnets},
                 {"Name": "interface-type", "Values": ["network_load_balancer"]}]
    )["NetworkInterfaces"]
    by_zone = {zone_ids[e["AvailabilityZone"]]: e["PrivateIpAddress"] for e in enis}
    assert len(by_zone) == 2, f"expected one load balancer address per zone, got {by_zone!r}"
    cidr = ipaddress.IPv4Network(_CIDR)
    for zone_id, address in by_zone.items():
        assert ipaddress.IPv4Address(address) in cidr, (
            f"load balancer address in {zone_id} is outside {_CIDR}: {address!r}"
        )

    lam = _relay_function(ctx, name)

    left = ctx.time_left()
    left = 1200.0 if left is None else left
    deadline = time.monotonic() + max(60.0, min(900.0, left - 420.0))
    while True:
        try:
            if arc.get_managed_resource(resourceIdentifier=arn).get("appliedWeights"):
                break
        except ClientError as exc:
            # ARC answers AccessDeniedException until it has registered the load balancer.
            if exc.response["Error"]["Code"] != "AccessDeniedException":
                raise
        assert time.monotonic() < deadline, "ARC never registered the load balancer"
        time.sleep(2)

    counter = iter(range(0x2000, 0x2100))

    def answer_until(want, what):
        limit = time.monotonic() + 300.0
        while True:
            got = _resolve(ctx, lam, name, host, next(counter))
            if got == (0, want):
                return
            assert time.monotonic() < limit, f"{what}: DNS answered {got!r}, expected {want!r}"
            time.sleep(5)  # poll-interval: the load balancer's records carry a 60 s TTL

    both = sorted(by_zone.values())
    answer_until(both, "before the shift")

    away, stay = sorted(by_zone)
    ctx.on_cleanup(lambda: _cancel_active(arc, arn))
    shift = arc.start_zonal_shift(
        resourceIdentifier=arn, awayFrom=away, expiresIn="30m", comment="sim2real dns check"
    )
    assert shift["status"] == "ACTIVE", f"new zonal shift status {shift['status']!r}"
    answer_until([by_zone[stay]], "while shifted away")

    arc.cancel_zonal_shift(zonalShiftId=shift["zonalShiftId"])
    answer_until(both, "after the cancel")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
