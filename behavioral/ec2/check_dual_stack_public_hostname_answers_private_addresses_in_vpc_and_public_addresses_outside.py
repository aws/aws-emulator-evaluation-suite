"""dual-stack-public-hostname-answers-private-addresses-in-vpc-and-public-addresses-outside."""
from __future__ import annotations

import base64
import io
import ipaddress
import json
import struct
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dual-stack-public-hostname-answers-private-addresses-in-vpc-and-public-addresses-outside"
GROUP = "public-hostname-dns"
SERVICES = ["ec2"]

_VPC_CIDR = "10.83.0.0/16"
_SUBNET_CIDRS = ("10.83.1.0/24", "10.83.2.0/24")
_A, _AAAA = 1, 28
_QID = 0x5D17

# Forwards one DNS message over TCP to the named server ("own" means the first nameserver in
# /etc/resolv.conf) and hands back the reply bytes, or a description of what went wrong.
_FORWARDER = '''
import base64
import socket


def _read(sock, size):
    data = b""
    while len(data) < size:
        part = sock.recv(size - len(data))
        if not part:
            raise EOFError("connection closed after %d of %d bytes" % (len(data), size))
        data += part
    return data


def handler(event, context):
    try:
        server = event["server"]
        if server == "own":
            with open("/etc/resolv.conf") as fh:
                server = next(l.split()[1] for l in fh if l.split()[:1] == ["nameserver"])
        wire = base64.b64decode(event["message"])
        with socket.create_connection((server, 53), timeout=6) as sock:
            sock.settimeout(6)
            sock.sendall(len(wire).to_bytes(2, "big") + wire)
            size = int.from_bytes(_read(sock, 2), "big")
            return {"answer": base64.b64encode(_read(sock, size)).decode()}
    except Exception as exc:
        return {"problem": "%s: %s" % (type(exc).__name__, exc)}
'''

_LAMBDA_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})
_ENI_POLICY = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Resource": "*", "Action": [
        "ec2:CreateNetworkInterface", "ec2:DescribeNetworkInterfaces",
        "ec2:DeleteNetworkInterface", "ec2:AssignPrivateIpAddresses",
        "ec2:UnassignPrivateIpAddresses"]}],
})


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
                raise AssertionError(f"log group {name} still present after {budget_s}s of deletes")
            time.sleep(interval_s)


def _cap(ctx, wanted_s):
    """A wait's deadline in seconds: ``wanted_s``, shortened to what the run has left."""
    left = ctx.time_left()
    return wanted_s if left is None else max(5.0, min(wanted_s, left - 30.0))


def _until(ctx, read, ready, *, wanted_s, about, longest_pause_s=10.0):
    """Read until ``ready`` holds, pausing from 2 s and backing off to ``longest_pause_s``."""
    deadline = time.monotonic() + _cap(ctx, wanted_s)
    pause = 2.0
    while True:
        seen = read()
        if ready(seen):
            return seen
        if time.monotonic() >= deadline:
            raise AssertionError(f"timed out waiting for {about}; last read {seen!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, longest_pause_s)


def _labels(kind, name):
    return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": name},
                                            {"Key": "sim2real", "Value": "dual-stack-hostname"}]}]


def _question(name, qtype):
    labels = b"".join(bytes([len(x)]) + x.encode("ascii") for x in name.rstrip(".").split("."))
    # 0x0100 sets recursion desired: both servers asked are recursive resolvers.
    return struct.pack(">HHHHHH", _QID, 0x0100, 1, 0, 0, 0) + labels + b"\0" + struct.pack(">HH", qtype, 1)


def _name_at(msg, pos):
    """The dotted name at ``pos`` (following compression pointers) and the offset after it."""
    parts, end, jumps = [], None, 0
    while True:
        size = msg[pos]
        if size & 0xC0 == 0xC0:
            if end is None:
                end = pos + 2
            pos = ((size & 0x3F) << 8) | msg[pos + 1]
            jumps += 1
            assert jumps < 32, "a name in the reply loops through compression pointers"
            continue
        if size == 0:
            return ".".join(parts).lower(), (end if end is not None else pos + 1)
        parts.append(msg[pos + 1 : pos + 1 + size].decode("ascii"))
        pos += 1 + size


def _decode(msg):
    """The reply's id, QR bit, RCODE and its answer records as (owner, type, address-or-None)."""
    qid, flags, qd, an, _ns, _ar = struct.unpack(">HHHHHH", msg[:12])
    pos = 12
    for _ in range(qd):
        pos = _name_at(msg, pos)[1] + 4
    records = []
    for _ in range(an):
        owner, pos = _name_at(msg, pos)
        rtype, _cls, _ttl, size = struct.unpack(">HHIH", msg[pos : pos + 10])
        pos += 10
        data = msg[pos : pos + size]
        pos += size
        if rtype == _A:
            records.append((owner, rtype, str(ipaddress.IPv4Address(data))))
        elif rtype == _AAAA:
            records.append((owner, rtype, str(ipaddress.IPv6Address(data))))
        else:
            records.append((owner, rtype, None))
    return {"id": qid, "qr": bool(flags & 0x8000), "rcode": flags & 0xF, "records": records}


def _forwarder(ctx, label, vpc_config=None):
    """A function that forwards DNS messages, inside the VPC when ``vpc_config`` is given."""
    iam, lam, logs = ctx.client("iam"), ctx.client("lambda"), ctx.client("logs")
    role = ctx.unique_name(f"sim2real-dshost-{label}-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=_LAMBDA_TRUST,
                               Tags=[{"Key": "sim2real", "Value": "dual-stack-hostname"}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    extra = {}
    if vpc_config is not None:
        iam.put_role_policy(RoleName=role, PolicyName="interfaces", PolicyDocument=_ENI_POLICY)
        ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="interfaces"),
                                 "NoSuchEntity"))
        extra["VpcConfig"] = vpc_config
    fn = ctx.unique_name(f"sim2real-dshost-{label}-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("forwarder.py", _FORWARDER)
    for attempt in range(10):
        try:
            lam.create_function(FunctionName=fn, Runtime="python3.13", Handler="forwarder.handler",
                                Role=role_arn, Code={"ZipFile": archive.getvalue()}, Timeout=20,
                                Tags={"sim2real": "dual-stack-hostname"}, **extra)
            break
        except ClientError as exc:
            # A new role or its inline policy reaches Lambda only after IAM propagates it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(3 * 2**attempt, 20))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn,
                                               WaiterConfig={"Delay": 2, "MaxAttempts": 300})
    return fn


def _ask(ctx, fn, server, name, qtype, vantage):
    """Send one query for ``name`` through function ``fn`` and log the exchange."""
    message = _question(name, qtype)
    answer = None
    try:
        out = ctx.client("lambda").invoke(FunctionName=fn, Payload=json.dumps(
            {"server": server, "message": base64.b64encode(message).decode()}).encode())
        body = json.loads(out["Payload"].read())
        assert not out.get("FunctionError"), f"the forwarder raised: {body!r}"
        assert "answer" in body, f"the {vantage} query went unanswered: {body.get('problem')!r}"
        answer = base64.b64decode(body["answer"])
    finally:
        ctx.dns_exchange(message, answer, vantage=vantage, service="ec2")
    return _decode(answer)


def _resolved(ctx, fn, server, name, qtype, vantage):
    """Poll until the server answers ``name`` with at least one record, then return the reply."""
    return _until(ctx, lambda: _ask(ctx, fn, server, name, qtype, vantage),
                  lambda r: r["rcode"] == 0 and any(t == qtype for _o, t, _d in r["records"]),
                  wanted_s=300, about=f"type {qtype} records for {name} ({vantage})")


def _release_function_interfaces(ctx, fn, subnet_ids, keep):
    """Delete the in-VPC function, then wait until no interface but ``keep`` is in the subnets.

    DeleteFunction returns before Lambda lets go of its interface; once detached it is deleted here.
    """
    ec2, lam = ctx.client("ec2"), ctx.client("lambda")
    _teardown(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException")()

    def others():
        found = ec2.describe_network_interfaces(Filters=[
            {"Name": "subnet-id", "Values": list(subnet_ids)}])["NetworkInterfaces"]
        rest = [e for e in found if e["NetworkInterfaceId"] != keep]
        for e in rest:
            if e["Status"] == "available" and e.get("Description", "").startswith("AWS Lambda VPC ENI"):
                _teardown(lambda i=e["NetworkInterfaceId"]: ec2.delete_network_interface(
                    NetworkInterfaceId=i), "InvalidNetworkInterfaceID.NotFound")()
        return rest

    _until(ctx, others, lambda rest: not rest, wanted_s=1500, longest_pause_s=15.0,
           about="Lambda to release its interfaces in the check's subnets")


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:data-plane",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A network interface's dual-stack public hostname answers A and AAAA queries with its private
    IPv4 and IPv6 addresses inside its VPC, and with its public IPv4 and IPv6 addresses outside it.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/hostname-types.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-dshost-")

    vpc_id = ec2.create_vpc(CidrBlock=_VPC_CIDR, AmazonProvidedIpv6CidrBlock=True,
                            TagSpecifications=_labels("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    v6_block = _until(ctx, lambda: [
        a["Ipv6CidrBlock"] for a in ec2.describe_vpcs(VpcIds=[vpc_id])["Vpcs"][0].get(
            "Ipv6CidrBlockAssociationSet", []) if a["Ipv6CidrBlockState"]["State"] == "associated"],
        bool, wanted_s=120, about="the VPC's IPv6 block to associate")[0]
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsHostnames={"Value": True})

    igw_id = ec2.create_internet_gateway(
        TagSpecifications=_labels("internet-gateway", name))["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_internet_gateway(InternetGatewayId=igw_id),
                             "InvalidInternetGatewayID.NotFound"))
    ec2.attach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id)
    ctx.on_cleanup(_teardown(lambda: ec2.detach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id),
                             "Gateway.NotAttached", "InvalidInternetGatewayID.NotFound"))

    zones = sorted((z["ZoneId"], z["ZoneName"]) for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert len(zones) >= 2, f"fewer than two available zones in {ctx.region}: {zones!r}"
    v6_subnets = list(ipaddress.ip_network(v6_block).subnets(new_prefix=64))
    subnet_ids = []
    for i, cidr in enumerate(_SUBNET_CIDRS):
        sid = ec2.create_subnet(VpcId=vpc_id, CidrBlock=cidr, Ipv6CidrBlock=str(v6_subnets[i + 1]),
                                AvailabilityZone=zones[i][1],
                                TagSpecifications=_labels("subnet", name))["Subnet"]["SubnetId"]
        ctx.on_cleanup(_teardown(lambda s=sid: ec2.delete_subnet(SubnetId=s), "InvalidSubnetID.NotFound"))
        subnet_ids.append(sid)
    group_id = ec2.describe_security_groups(Filters=[
        {"Name": "vpc-id", "Values": [vpc_id]},
        {"Name": "group-name", "Values": ["default"]}])["SecurityGroups"][0]["GroupId"]

    allocation = ec2.allocate_address(Domain="vpc", TagSpecifications=_labels("elastic-ip", name))
    allocation_id, public_v4 = allocation["AllocationId"], allocation["PublicIp"]
    ctx.on_cleanup(_teardown(lambda: ec2.release_address(AllocationId=allocation_id),
                             "InvalidAllocationID.NotFound"))
    eni = ec2.create_network_interface(SubnetId=subnet_ids[0], Ipv6AddressCount=1, Description=name,
                                       TagSpecifications=_labels("network-interface", name))
    eni_id = eni["NetworkInterface"]["NetworkInterfaceId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_network_interface(NetworkInterfaceId=eni_id),
                             "InvalidNetworkInterfaceID.NotFound"))
    association_id = ec2.associate_address(AllocationId=allocation_id,
                                           NetworkInterfaceId=eni_id)["AssociationId"]
    ctx.on_cleanup(_teardown(lambda: ec2.disassociate_address(AssociationId=association_id),
                             "InvalidAssociationID.NotFound"))
    private_v4 = eni["NetworkInterface"]["PrivateIpAddress"]
    v6 = str(ipaddress.IPv6Address(eni["NetworkInterface"]["Ipv6Addresses"][0]["Ipv6Address"]))

    changed = ec2.modify_public_ip_dns_name_options(NetworkInterfaceId=eni_id,
                                                    HostnameType="public-dual-stack-dns-name")
    # The dual-stack name pins the Elastic IP; the IPv6 type lets the address be disassociated.
    ctx.on_cleanup(_teardown(lambda: ec2.modify_public_ip_dns_name_options(
        NetworkInterfaceId=eni_id, HostnameType="public-ipv6-dns-name"),
        "InvalidNetworkInterfaceID.NotFound"))
    assert changed["Successful"] is True, f"switching to the dual-stack hostname type answered {changed!r}"
    options = _until(ctx, lambda: ec2.describe_network_interfaces(NetworkInterfaceIds=[eni_id])[
        "NetworkInterfaces"][0].get("PublicIpDnsNameOptions", {}),
        lambda o: o.get("DnsHostnameType") == "public-dual-stack-dns-name"
        and o.get("PublicDualStackDnsName"),
        wanted_s=120, about="the interface to report its dual-stack hostname")
    hostname = options["PublicDualStackDnsName"].lower().rstrip(".")
    assert hostname.split(".")[1:2] == [ctx.region], (
        f"the dual-stack hostname {hostname!r} does not name the Region {ctx.region!r} as its second label")

    inside_fn = _forwarder(ctx, "in", {"SubnetIds": subnet_ids, "SecurityGroupIds": [group_id]})
    try:
        outside_fn = _forwarder(ctx, "out")
        resolver = str(ipaddress.ip_network(_VPC_CIDR).network_address + 2)
        observed = {}
        for vantage, fn, server in (("vpc", inside_fn, resolver), ("function", outside_fn, "own")):
            for qtype in (_A, _AAAA):
                reply = _resolved(ctx, fn, server, hostname, qtype, vantage)
                assert reply["id"] == _QID and reply["qr"], f"the reply does not answer the query: {reply!r}"
                observed[(vantage, qtype)] = sorted(
                    (owner, t, data) for owner, t, data in reply["records"])
    finally:
        _release_function_interfaces(ctx, inside_fn, subnet_ids, eni_id)

    expected = {
        ("vpc", _A): [(hostname, _A, private_v4)],
        ("vpc", _AAAA): [(hostname, _AAAA, v6)],
        ("function", _A): [(hostname, _A, public_v4)],
        ("function", _AAAA): [(hostname, _AAAA, v6)],
    }
    for key, want in expected.items():
        assert observed[key] == want, (
            f"{key[0]} type {key[1]} answer for {hostname} was {observed[key]!r}, expected {want!r}")
    assert public_v4 != private_v4, f"the public and private IPv4 addresses are both {public_v4!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
