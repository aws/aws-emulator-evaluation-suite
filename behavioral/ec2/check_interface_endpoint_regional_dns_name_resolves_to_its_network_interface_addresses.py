"""interface-endpoint-regional-dns-name-resolves-to-its-network-interface-addresses."""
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

CHECK = "interface-endpoint-regional-dns-name-resolves-to-its-network-interface-addresses"
GROUP = "vpc-dns-data-plane"
SERVICES = ["ec2"]

_SCENARIO = "vpcdns-vpce"
_CIDR = "10.95.0.0/16"

# A function inside the check's own VPC relays one UDP query to the VPC's Resolver and returns the
# reply bytes. It decides nothing: every outcome is a return value.
_RELAY_SRC = '''
import base64
import socket


def handler(event, context):
    try:
        msg = base64.b64decode(event["query"])
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(float(event.get("timeout", 5)))
        try:
            sock.sendto(msg, (event["server"], 53))
            data, _addr = sock.recvfrom(4096)
        except socket.timeout:
            return {"timeout": True}
        finally:
            sock.close()
        return {"reply": base64.b64encode(data).decode()}
    except Exception as exc:
        return {"error": type(exc).__name__ + ": " + str(exc)}
'''

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}
    ],
}
_VPC_ACCESS_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaVPCAccessExecutionRole"
_AL2023_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_INSTANCE_TYPE = "t3.micro"
_QUERY_ID = 0x5D1A
_TYPE_A = 1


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


def _budget_s(ctx, cap_s):
    """A wait's timeout: cap_s, bounded by the run's remaining time less 5 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _poll(ctx, read, done, *, cap_s, what, interval_s=2.0):
    """Read until done(value) holds; fail naming the last value once the budget is spent."""
    budget = _budget_s(ctx, cap_s)
    deadline = time.monotonic() + budget
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"gave up after {budget:.0f}s waiting for {what}; last={value!r}")
        time.sleep(interval_s)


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


def _tag_list(name):
    return [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": _SCENARIO}]


def _retry_dependency(undo, *not_found):
    """Run undo(), waiting out DependencyViolation for at most ten attempts with backoff."""
    for attempt in range(10):
        try:
            undo()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in not_found:
                return
            if code != "DependencyViolation" or attempt == 9:
                raise
            time.sleep(min(2 * 2**attempt, 30))


def _new_state():
    return {"vpc": None, "subnets": [], "fn": None, "instances": [], "endpoints": []}


def _network(ctx, st, cidr, zone_names):
    """Create the check's VPC and one /24 subnet per zone; return (vpc_id, subnet_ids, group_id)."""
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-vpcdns-")
    vpc_id = ec2.create_vpc(
        CidrBlock=cidr, TagSpecifications=[{"ResourceType": "vpc", "Tags": _tag_list(name)}]
    )["Vpc"]["VpcId"]
    st["vpc"] = vpc_id
    ctx.on_cleanup(_teardown(lambda: _retry_dependency(
        lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"), "InvalidVpcID.NotFound"))
    ec2.get_waiter("vpc_available").wait(
        VpcIds=[vpc_id], WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    base = ipaddress.ip_network(cidr)
    subnet_ids = []
    for index, zone in enumerate(zone_names):
        subnet_id = ec2.create_subnet(
            VpcId=vpc_id,
            CidrBlock=str(list(base.subnets(new_prefix=24))[index]),
            AvailabilityZone=zone,
            TagSpecifications=[{"ResourceType": "subnet", "Tags": _tag_list(name)}],
        )["Subnet"]["SubnetId"]
        st["subnets"].append(subnet_id)
        subnet_ids.append(subnet_id)
        ctx.on_cleanup(_teardown(lambda s=subnet_id: _retry_dependency(
            lambda: ec2.delete_subnet(SubnetId=s), "InvalidSubnetID.NotFound"),
            "InvalidSubnetID.NotFound"))
    groups = ec2.describe_security_groups(Filters=[
        {"Name": "vpc-id", "Values": [vpc_id]}, {"Name": "group-name", "Values": ["default"]},
    ])["SecurityGroups"]
    assert len(groups) == 1, f"expected one default security group in the new VPC, got {groups!r}"
    return vpc_id, subnet_ids, groups[0]["GroupId"]


def _usable_zones(ec2, *, instance_type=None, endpoint_service=None):
    """Available zone names, narrowed to those offering the instance type or endpoint service."""
    zones = {z["ZoneName"] for z in ec2.describe_availability_zones(Filters=[
        {"Name": "state", "Values": ["available"]},
        {"Name": "zone-type", "Values": ["availability-zone"]},
    ])["AvailabilityZones"]}
    if instance_type:
        offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [instance_type]}],
        )["InstanceTypeOfferings"]}
        zones &= offered
    if endpoint_service:
        details = ec2.describe_vpc_endpoint_services(ServiceNames=[endpoint_service])["ServiceDetails"]
        assert len(details) == 1, f"endpoint service lookup returned {details!r}"
        zones &= set(details[0]["AvailabilityZones"])
    return sorted(zones)


def _vpc_attribute(ec2, vpc_id, attribute):
    key = attribute[0].upper() + attribute[1:]
    return ec2.describe_vpc_attribute(VpcId=vpc_id, Attribute=attribute)[key]["Value"]


def _relay(ctx, st, subnet_id, group_id):
    """Create a VPC-attached relay function; return (lambda client, function name)."""
    iam, lam, logs = ctx.client("iam"), ctx.client("lambda"), ctx.client("logs")
    role = ctx.unique_name("sim2real-vpcdns-role-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": _SCENARIO}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=role, PolicyArn=_VPC_ACCESS_POLICY)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=role, PolicyArn=_VPC_ACCESS_POLICY), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-vpcdns-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    package = io.BytesIO()
    with zipfile.ZipFile(package, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _RELAY_SRC)
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.12", Handler="index.handler", Role=role_arn,
                Code={"ZipFile": package.getvalue()}, Timeout=30,
                VpcConfig={"SubnetIds": [subnet_id], "SecurityGroupIds": [group_id]},
                Tags={"sim2real": _SCENARIO},
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            # A role created moments ago may not be assumable yet.
            if (err["Code"] != "InvalidParameterValueException"
                    or "cannot be assumed" not in err["Message"] or attempt == 9):
                raise
            time.sleep(min(2 * 2**attempt, 15))
    st["fn"] = fn
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": int(_budget_s(ctx, 600) // 2)})
    return lam, fn


def _launch(ctx, st, subnet_id, group_id):
    """Run one instance of the smallest type in the subnet and wait until it is running."""
    ec2 = ctx.client("ec2")
    ami = ctx.client("ssm").get_parameter(Name=_AL2023_AMI_PARAM)["Parameter"]["Value"]
    name = ctx.unique_name("sim2real-vpcdns-i-")
    instance_id = ec2.run_instances(
        ImageId=ami, InstanceType=_INSTANCE_TYPE, MinCount=1, MaxCount=1, SubnetId=subnet_id,
        SecurityGroupIds=[group_id], MetadataOptions={"HttpTokens": "required"},
        TagSpecifications=[
            {"ResourceType": "instance", "Tags": _tag_list(name)},
            {"ResourceType": "volume", "Tags": _tag_list(name)},
        ],
    )["Instances"][0]["InstanceId"]
    st["instances"].append(instance_id)
    ctx.on_cleanup(lambda: _terminate(ctx, instance_id))
    ec2.get_waiter("instance_running").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": int(_budget_s(ctx, 600) // 2)})
    return instance_id


def _terminate(ctx, instance_id):
    ec2 = ctx.client("ec2")
    _teardown(lambda: ec2.terminate_instances(InstanceIds=[instance_id]),
              "InvalidInstanceID.NotFound")()
    ec2.get_waiter("instance_terminated").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 300})


def _drain(ctx, st):
    """Terminate instances, delete endpoints, delete the relay and wait for its network interfaces.

    DeleteFunction returns before Lambda releases its interface, which pins the subnet.
    """
    ec2 = ctx.client("ec2")
    for instance_id in st["instances"]:
        _terminate(ctx, instance_id)
    for endpoint_id in st["endpoints"]:
        _delete_endpoint(ctx, endpoint_id)
    if st["fn"]:
        _teardown(lambda: ctx.client("lambda").delete_function(FunctionName=st["fn"]),
                  "ResourceNotFoundException")()
    if not st["subnets"]:
        return
    deadline = time.monotonic() + _budget_s(ctx, 1500)
    delay = 2.0
    while True:
        enis = ec2.describe_network_interfaces(Filters=[
            {"Name": "subnet-id", "Values": st["subnets"]}])["NetworkInterfaces"]
        if not enis:
            return
        for eni in enis:
            if eni["Status"] == "available":
                _teardown(lambda e=eni["NetworkInterfaceId"]: ec2.delete_network_interface(
                    NetworkInterfaceId=e), "InvalidNetworkInterfaceID.NotFound")()
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"{len(enis)} network interface(s) still in the check's subnets at the end of the wait")
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)


def _delete_endpoint(ctx, endpoint_id):
    ec2 = ctx.client("ec2")
    result = ec2.delete_vpc_endpoints(VpcEndpointIds=[endpoint_id])
    unsuccessful = [u for u in result.get("Unsuccessful", [])
                    if u["Error"]["Code"] != "InvalidVpcEndpoint.NotFound"]
    assert not unsuccessful, f"the endpoint delete was refused: {unsuccessful!r}"
    deadline = time.monotonic() + _budget_s(ctx, 600)
    while True:
        try:
            found = ec2.describe_vpc_endpoints(VpcEndpointIds=[endpoint_id])["VpcEndpoints"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "InvalidVpcEndpointId.NotFound":
                return
            raise
        if not found or found[0]["State"].lower() == "deleted":
            return
        if time.monotonic() >= deadline:
            raise AssertionError(f"the endpoint is still {found[0]['State']!r} at the end of the wait")
        time.sleep(2)


def _internal_name(region, ip):
    """The instance's private IPv4 DNS name for ``ip``."""
    domain = "ec2.internal" if region == "us-east-1" else f"{region}.compute.internal"
    return f"ip-{ip.replace('.', '-')}.{domain}"


def _resolver_ip(cidr):
    """The VPC Resolver sits at the VPC's base address plus two."""
    return str(ipaddress.ip_network(cidr).network_address + 2)


def _encode_query(name, qtype=_TYPE_A):
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in name.rstrip(".").split("."))
    # Flags 0x0100: a plain query with recursion desired.
    return struct.pack(">HHHHHH", _QUERY_ID, 0x0100, 1, 0, 0, 0) + qname + b"\0" + struct.pack(">HH", qtype, 1)


def _read_name(msg, pos):
    labels, end, hops = [], None, 0
    while True:
        size = msg[pos]
        if size & 0xC0 == 0xC0:
            end = pos + 2 if end is None else end
            pos = ((size & 0x3F) << 8) | msg[pos + 1]
            hops += 1
            assert hops < 20, "compression pointers loop"
            continue
        if size == 0:
            return ".".join(labels).lower(), (pos + 1 if end is None else end)
        labels.append(msg[pos + 1 : pos + 1 + size].decode("ascii"))
        pos += 1 + size


def _parse(msg):
    """The header fields and the answer records (A as dotted quad, CNAME as a name)."""
    qid, flags, qd, an, _ns, _ar = struct.unpack(">HHHHHH", msg[:12])
    pos = 12
    for _ in range(qd):
        _, pos = _read_name(msg, pos)
        pos += 4
    answers = []
    for _ in range(an):
        name, pos = _read_name(msg, pos)
        rtype, _cls, ttl, length = struct.unpack(">HHIH", msg[pos : pos + 10])
        pos += 10
        if rtype == _TYPE_A:
            data = ".".join(str(b) for b in msg[pos : pos + 4])
        elif rtype == 5:
            data, _ = _read_name(msg, pos)
        else:
            data = msg[pos : pos + length].hex()
        pos += length
        answers.append({"name": name, "type": rtype, "ttl": ttl, "data": data})
    return {"id": qid, "response": bool(flags & 0x8000), "rcode": flags & 0xF, "answers": answers}


def _ask(ctx, lam, fn, server, name):
    """Send one A query for ``name`` to ``server`` through the relay; None when no reply came."""
    query = _encode_query(name)
    reply = None
    try:
        resp = lam.invoke(
            FunctionName=fn,
            Payload=json.dumps({"server": server, "query": base64.b64encode(query).decode()}).encode(),
        )
        body = json.loads(resp["Payload"].read())
        assert not resp.get("FunctionError"), f"the relay function failed to run: {body!r}"
        assert "error" not in body, f"the relay could not send the query: {body['error']!r}"
        if body.get("timeout"):
            return None
        reply = base64.b64decode(body["reply"])
    finally:
        ctx.dns_exchange(query, reply, vantage="vpc", service="ec2")
    return _parse(reply)


_ENDPOINT_SERVICE = "sqs"


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:endpoint", "plane:data",
      "depends:aws-managed-policy:AWSLambdaVPCAccessExecutionRole")
def run(ctx) -> None:
    """An interface endpoint's Regional DNS name resolves, through the VPC Resolver, to exactly
    the private addresses of the endpoint's network interfaces, one per subnet.

    Reference: https://docs.aws.amazon.com/vpc/latest/privatelink/privatelink-access-aws-services.html
    """
    st = _new_state()
    try:
        _claim(ctx, st)
    finally:
        _drain(ctx, st)


def _claim(ctx, st) -> None:
    ec2 = ctx.client("ec2")
    service = f"com.amazonaws.{ctx.region}.{_ENDPOINT_SERVICE}"
    zones = _usable_zones(ec2, endpoint_service=service)
    assert len(zones) >= 2, f"fewer than two available zones serve {service!r}: {zones!r}"
    vpc_id, subnets, group_id = _network(ctx, st, _CIDR, zones[:2])
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsHostnames={"Value": True})
    lam, fn = _relay(ctx, st, subnets[0], group_id)

    endpoint_id = ec2.create_vpc_endpoint(
        VpcEndpointType="Interface", VpcId=vpc_id, ServiceName=service, SubnetIds=subnets,
        SecurityGroupIds=[group_id], PrivateDnsEnabled=False,
        TagSpecifications=[{"ResourceType": "vpc-endpoint",
                            "Tags": _tag_list(ctx.unique_name("sim2real-vpcdns-ep-"))}],
    )["VpcEndpoint"]["VpcEndpointId"]
    st["endpoints"].append(endpoint_id)
    ctx.on_cleanup(lambda: _delete_endpoint(ctx, endpoint_id))
    endpoint = _poll(
        ctx, lambda: ec2.describe_vpc_endpoints(VpcEndpointIds=[endpoint_id])["VpcEndpoints"][0],
        lambda got: got["State"].lower() in ("available", "failed", "rejected"),
        cap_s=900, what="the interface endpoint to leave pending")
    assert endpoint["State"].lower() == "available", f"the endpoint ended {endpoint['State']!r}"

    enis = ec2.describe_network_interfaces(
        NetworkInterfaceIds=endpoint["NetworkInterfaceIds"])["NetworkInterfaces"]
    expected = sorted(e["PrivateIpAddress"] for e in enis)
    assert len(expected) == 2, f"expected one interface per subnet, found addresses {expected!r}"
    zone_suffixes = tuple(f"-{z}" for z in zones[:2])
    regional = [
        d["DnsName"].lower() for d in endpoint["DnsEntries"]
        if not d["DnsName"].split(".")[0].lower().endswith(zone_suffixes)
    ]
    assert len(regional) == 1, f"expected one Regional DNS name, entries were {endpoint['DnsEntries']!r}"
    name = regional[0]
    labels = name.split(".")
    assert (labels[0].startswith(endpoint_id), labels[1], labels[2], labels[3]) == (
        True, _ENDPOINT_SERVICE, ctx.region, "vpce"), (
        f"the Regional DNS name {name!r} does not carry the endpoint id, service label and region")

    reply = _poll(
        ctx, lambda: _ask(ctx, lam, fn, _resolver_ip(_CIDR), name),
        lambda got: got is not None and got["rcode"] == 0 and got["answers"],
        cap_s=180, what=f"the VPC Resolver to answer the Regional DNS name {name!r}")
    kinds = {(a["name"], a["type"]) for a in reply["answers"]}
    assert kinds == {(name, _TYPE_A)}, f"the answer section holds {reply['answers']!r}"
    got = sorted(a["data"] for a in reply["answers"])
    assert got == expected, (
        f"the Regional DNS name answered {got!r}, the endpoint interfaces hold {expected!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
