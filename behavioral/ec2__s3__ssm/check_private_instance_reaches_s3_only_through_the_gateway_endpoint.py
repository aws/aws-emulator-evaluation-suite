"""private-instance-reaches-s3-only-through-the-gateway-endpoint."""
from __future__ import annotations

import hashlib
import json
import sys
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "private-instance-reaches-s3-only-through-the-gateway-endpoint"
GROUP = "data-plane"
SERVICES = ["ec2", "s3", "ssm"]

_VPC_CIDR = "10.70.0.0/16"
_PUBLIC_CIDR = "10.70.0.0/24"
_PRIVATE_CIDR = "10.70.10.0/24"
_INSTANCE_TYPE = "t3.micro"
_AL2023_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_SSM_CORE_POLICY = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
_PAYLOAD_BYTES = 65536
_TERMINAL = ("Success", "Cancelled", "TimedOut", "Failed", "Cancelling")
_THROTTLE = ("Throttling", "ThrottlingException", "RequestLimitExceeded", "TooManyUpdates")
# With the gateway endpoint deleted, aws-cli/2 on the guest reports exactly this and exits 255.
_NO_ROUTE_STDERR = "Connect timeout on endpoint URL"


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:data-plane", "concern:e2e", "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An S3 gateway VPC endpoint is a private instance's only path to S3: deleting it makes the
    identical command on the same host fail to write (a TCP connect timeout) while SSM keeps working,
    and re-creating it makes the same command succeed again.
    """
    ec2 = ctx.client("ec2")
    s3 = ctx.client("s3")
    ssm = ctx.client("ssm")
    iam = ctx.client("iam")
    st: dict = {"iface": [], "gw": [], "rt": [], "subnets": [], "sgs": []}
    started = time.monotonic()
    try:
        _build(ctx, ec2, s3, ssm, iam, st)
        _arms(ctx, ec2, s3, ssm, st)
    finally:
        st["elapsed_s"] = round(time.monotonic() - started, 1)
        _teardown(ec2, s3, iam, st)


# ===== the fixture ==========================================================
def _build(ctx, ec2, s3, ssm, iam, st) -> None:
    region = ctx.region
    name = ctx.unique_name("sim2real-b1gw-")
    st["name"] = name
    st["region"] = region
    st["nonce"] = name

    zone = _usable_zone(ec2)
    vpc_id = ec2.create_vpc(
        CidrBlock=_VPC_CIDR,
        TagSpecifications=[{"ResourceType": "vpc", "Tags": _tags_for(name)}],
    )["Vpc"]["VpcId"]
    st["vpc"] = vpc_id
    ctx.on_cleanup(_gone_ok(lambda: ec2.delete_vpc(VpcId=vpc_id)))
    ec2.get_waiter("vpc_available").wait(VpcIds=[vpc_id], WaiterConfig={"Delay": 2, "MaxAttempts": 300})
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsSupport={"Value": True})
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsHostnames={"Value": True})

    igw_id = ec2.create_internet_gateway(
        TagSpecifications=[{"ResourceType": "internet-gateway", "Tags": _tags_for(name)}],
    )["InternetGateway"]["InternetGatewayId"]
    st["igw"] = igw_id
    ctx.on_cleanup(_gone_ok(lambda: ec2.delete_internet_gateway(InternetGatewayId=igw_id)))
    ec2.attach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id)

    public_subnet = _create_subnet(ctx, ec2, st, _PUBLIC_CIDR, zone, name + "-public")
    private_subnet = _create_subnet(ctx, ec2, st, _PRIVATE_CIDR, zone, name + "-private")
    st["private_subnet"] = private_subnet

    st["public_rt"] = _create_route_table(ctx, ec2, st, public_subnet, name + "-public-rt")
    ec2.create_route(RouteTableId=st["public_rt"], DestinationCidrBlock="0.0.0.0/0",
                     GatewayId=igw_id)
    st["private_rt"] = _create_route_table(ctx, ec2, st, private_subnet, name + "-private-rt")

    instance_sg = ec2.create_security_group(
        GroupName=name + "-instance", Description="sim2real b1 private instance", VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _tags_for(name)}],
    )["GroupId"]
    st["sgs"].append(instance_sg)
    ctx.on_cleanup(_gone_ok(lambda: ec2.delete_security_group(GroupId=instance_sg)))
    endpoint_sg = ec2.create_security_group(
        GroupName=name + "-endpoint", Description="sim2real b1 interface endpoints", VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _tags_for(name)}],
    )["GroupId"]
    st["sgs"].append(endpoint_sg)
    ctx.on_cleanup(_gone_ok(lambda: ec2.delete_security_group(GroupId=endpoint_sg)))
    ec2.authorize_security_group_ingress(
        GroupId=endpoint_sg,
        IpPermissions=[{"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
                        "UserIdGroupPairs": [{"GroupId": instance_sg}]}],
    )

    # The control channel: SSM over three interface endpoints, cleanly disjoint from S3.
    for svc in ("ssm", "ssmmessages", "ec2messages"):
        ep = ec2.create_vpc_endpoint(
            VpcEndpointType="Interface", VpcId=vpc_id,
            ServiceName=f"com.amazonaws.{region}.{svc}",
            SubnetIds=[private_subnet], SecurityGroupIds=[endpoint_sg], PrivateDnsEnabled=True,
            TagSpecifications=[{"ResourceType": "vpc-endpoint", "Tags": _tags_for(name)}],
        )["VpcEndpoint"]["VpcEndpointId"]
        st["iface"].append(ep)
        ctx.on_cleanup(_gone_ok(lambda ep=ep: ec2.delete_vpc_endpoints(VpcEndpointIds=[ep])))
    for ep in st["iface"]:
        _poll(lambda ep=ep: _endpoint_state(ec2, ep), lambda s: s == "available",
              timeout_s=420, interval_s=10, what=f"interface endpoint {ep} becoming available")

    bucket = name + "-bkt"
    st["bucket"] = bucket
    create = {"Bucket": bucket}
    if region != "us-east-1":  # S3 refuses a us-east-1 LocationConstraint
        create["CreateBucketConfiguration"] = {"LocationConstraint": region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_gone_ok(lambda: s3.delete_bucket(Bucket=bucket)))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": _tags_for(name)})

    st["gw"].append(_create_gateway_endpoint(ctx, ec2, st, name))

    role_name = name + "-role"
    st["role"] = role_name
    st["profile"] = role_name
    _create_instance_role(ctx, iam, role_name, bucket)

    ami = ssm.get_parameter(Name=_AL2023_AMI_PARAM)["Parameter"]["Value"]
    instance_id = _call_with_retry(
        lambda: ec2.run_instances(
            ImageId=ami, InstanceType=_INSTANCE_TYPE, MinCount=1, MaxCount=1,
            NetworkInterfaces=[{"DeviceIndex": 0, "SubnetId": private_subnet,
                                "Groups": [instance_sg], "AssociatePublicIpAddress": False}],
            IamInstanceProfile={"Name": role_name},
            MetadataOptions={"HttpTokens": "required", "HttpEndpoint": "enabled"},
            TagSpecifications=[{"ResourceType": rt, "Tags": _tags_for(name)}
                               for rt in ("instance", "volume")],
        ),
        codes=_THROTTLE + ("InvalidParameterValue",), retries=30, delay=5.0,
    )["Instances"][0]["InstanceId"]
    st["instance"] = instance_id
    # Registered BEFORE any readiness poll: a host that never registers must not strand billing.
    ctx.on_cleanup(_gone_ok(lambda: ec2.terminate_instances(InstanceIds=[instance_id])))
    # RunInstances is eventually consistent: DescribeInstances can 404 an id it has just minted.
    described = _call_with_retry(
        lambda: ec2.describe_instances(InstanceIds=[instance_id]),
        codes=_THROTTLE + ("InvalidInstanceID.NotFound",), retries=12, delay=5.0,
    )["Reservations"][0]["Instances"][0]
    assert described.get("PublicIpAddress") is None, (
        f"the instance must have no public address at all, it has {described!r}")
    info = _poll(
        lambda: _agent_view(ssm, instance_id),
        lambda i: i is not None and i.get("PingStatus") == "Online",
        timeout_s=600, interval_s=10,
        what=f"the SSM agent on private instance {instance_id} coming Online over the interface "
             f"endpoints {st['iface']!r}")
    assert info["PingStatus"] == "Online", f"agent view was {info!r}"


# ===== the three arms =======================================================
def _arms(ctx, ec2, s3, ssm, st) -> None:
    region, bucket, nonce = st["region"], st["bucket"], st["nonce"]
    instance_id, private_rt = st["instance"], st["private_rt"]
    key1, key2, key3 = "arm/positive", "arm/negative", "arm/rearm"
    expected1 = _payload(nonce + ":1", _PAYLOAD_BYTES)
    expected3 = _payload(nonce + ":3", _PAYLOAD_BYTES)

    # --- the route the gateway endpoint installs -----------------------------
    rt = _route_table(ec2, private_rt)
    pl_routes = [r for r in rt["Routes"] if r.get("DestinationPrefixListId")]
    assert len(pl_routes) == 1, (
        f"the gateway endpoint must install exactly one managed-prefix-list route on "
        f"{private_rt!r}; the table holds {rt['Routes']!r}"
    )
    assert pl_routes[0].get("GatewayId") == st["gw"][0], (
        f"the prefix-list route must point at the gateway endpoint {st['gw'][0]!r}, it points at "
        f"{pl_routes[0]!r}"
    )
    assert [r for r in rt["Routes"] if r.get("DestinationCidrBlock") == "0.0.0.0/0"] == [], (
        f"the private route table must have no internet path at all; it holds {rt['Routes']!r}"
    )
    pl_id = pl_routes[0]["DestinationPrefixListId"]
    pl = ec2.describe_prefix_lists(PrefixListIds=[pl_id])["PrefixLists"]
    assert len(pl) == 1 and pl[0]["PrefixListName"] == f"com.amazonaws.{region}.s3", (
        f"the route's prefix list {pl_id!r} must be the in-region S3 prefix list, it is {pl!r}"
    )
    public_routes = _route_table(ec2, st["public_rt"])["Routes"]
    assert [r["GatewayId"] for r in public_routes
            if r.get("DestinationCidrBlock") == "0.0.0.0/0"] == [st["igw"]], (
        f"the SAME VPC's public route table must carry the internet route, so the private table's "
        f"lack of one is a per-route-table fact and not a VPC-wide one; the public table holds "
        f"{public_routes!r}"
    )

    # --- arm 1: the write works ---------------------------------------------
    inv1 = _run_phase(ssm, instance_id, _guest_script(region, bucket, key1, nonce + ":1"))
    p1 = _payload_json(inv1)
    assert inv1["ResponseCode"] == 0, (
        f"the write through the gateway endpoint failed: rc={inv1['ResponseCode']!r} payload={p1!r}"
    )
    assert inv1["StandardErrorContent"] == "", (
        f"the guest script wrote to stderr: {inv1['StandardErrorContent']!r}"
    )
    assert p1["IMDSV1"] == "401", (
        f"with HttpTokens=required a tokenless IMDS read must be refused with 401, the guest "
        f"observed {p1['IMDSV1']!r}"
    )
    assert p1["IID"] == instance_id, (
        f"the guest read instance id {p1['IID']!r} out of IMDSv2, RunInstances returned "
        f"{instance_id!r}"
    )
    sha1 = hashlib.sha256(expected1).hexdigest()
    assert p1["PUTSHA"] == sha1, (
        f"the guest generated {p1['PUTSHA']!r}, the check predicts {sha1!r}"
    )
    assert p1["GETSHA"] == sha1, (
        f"the bytes read back through the endpoint differ from those written: "
        f"{p1['GETSHA']!r} != {sha1!r}"
    )
    # A refusal, not a reach: the guest must FAIL to connect to an unrelated public host, so the
    # leg runs the same on any target.
    assert p1["INET"] == "000", (
        f"the guest must have no internet path, so curl must report its no-connection code 000 "
        f"for an unrelated public host; it reported {p1['INET']!r}"
    )
    head1 = s3.head_object(Bucket=bucket, Key=key1)
    assert head1["ContentLength"] == _PAYLOAD_BYTES, (
        f"S3 holds {head1['ContentLength']!r} bytes for {key1!r}, the guest wrote {_PAYLOAD_BYTES}"
    )
    assert head1["ETag"].strip('"') == hashlib.md5(expected1).hexdigest(), (
        f"the object's ETag {head1['ETag']!r} is not the MD5 of the bytes the check predicts "
        f"({hashlib.md5(expected1).hexdigest()!r})"
    )

    # --- arm 2: withdraw the path, send the identical command ---------------
    _delete_endpoints(ec2, [st["gw"].pop(0)])
    _poll(lambda: [r.get("DestinationPrefixListId")
                   for r in _route_table(ec2, private_rt)["Routes"]],
          lambda ids: not any(ids), timeout_s=300, interval_s=5,
          what=f"the prefix-list route disappearing from {private_rt!r} after DeleteVpcEndpoints")
    # Control-plane withdrawal and data-plane convergence are two events. The probe is READ-ONLY
    # (`head-bucket`), so a probe that still succeeds mid-convergence cannot pollute the
    # bucket-contents assertion below.
    down = _poll(lambda: _run_phase(ssm, instance_id, _probe_script(region, bucket))
                 .get("ResponseCode"),
                 lambda rc: rc != 0, timeout_s=420, interval_s=10,
                 what="the guest losing S3 reachability after the endpoint was deleted")
    assert down != 0, f"the read-only probe still reached S3: {down!r}"

    inv2 = _run_phase(ssm, instance_id, _guest_script(region, bucket, key2, nonce + ":2"))
    p2 = _payload_json(inv2)
    assert inv2["ResponseCode"] == 255, (
        f"with the gateway endpoint gone the aws CLI must fail with its connection-error exit "
        f"status 255; the invocation reported {inv2['ResponseCode']!r} payload={p2!r}"
    )
    assert _NO_ROUTE_STDERR in p2["put_stderr"], (
        f"the failure must be a TCP-level connection failure, i.e. no route; the guest recorded "
        f"{p2['put_stderr']!r}"
    )
    assert "AccessDenied" not in p2["put_stderr"], (
        f"a permission error here would mean the check is measuring authorization and not routing; "
        f"the guest recorded {p2['put_stderr']!r}"
    )
    # The control that makes the absence about the route: the SAME failing invocation proves the
    # host was alive and IMDS worked while S3 was unreachable.
    assert p2["IID"] == instance_id, (
        f"the failing invocation must still have read its own instance id from IMDS, proving the "
        f"host was alive; it reported {p2['IID']!r}"
    )
    assert p2["PUTSHA"] == hashlib.sha256(_payload(nonce + ":2", _PAYLOAD_BYTES)).hexdigest(), (
        f"the guest must still have generated its payload locally; it reported {p2['PUTSHA']!r}"
    )

    absent = _error_code(lambda: s3.head_object(Bucket=bucket, Key=key2))
    assert absent == "404", (
        f"the object written with no route to S3 EXISTS: HeadObject on {key2!r} returned {absent!r}"
    )
    held = _holds_for(
        lambda: (_error_code(lambda: s3.head_object(Bucket=bucket, Key=key2)),
                 s3.head_object(Bucket=bucket, Key=key1)["ContentLength"]),
        lambda pair: pair == ("404", _PAYLOAD_BYTES),
        seconds=60, interval_s=10,
        what=f"{key2!r} staying absent while {key1!r} stays present")
    assert held == ("404", _PAYLOAD_BYTES), (
        f"the negative arm's key did not stay absent while the positive arm's key stayed present: "
        f"{held!r}"
    )

    # --- arm 3: put the path back, send the identical command ---------------
    st["gw"].append(_create_gateway_endpoint(ctx, ec2, st, st["name"]))
    rt3 = _poll(lambda: [r for r in _route_table(ec2, private_rt)["Routes"]
                         if r.get("DestinationPrefixListId")],
                lambda rs: len(rs) == 1 and rs[0].get("GatewayId") == st["gw"][0],
                timeout_s=300, interval_s=5,
                what=f"the prefix-list route reappearing for {st['gw'][0]!r}")
    assert rt3[0]["GatewayId"] == st["gw"][0], f"the re-armed route points at {rt3[0]!r}"
    up = _poll(lambda: _run_phase(ssm, instance_id, _probe_script(region, bucket))
               .get("ResponseCode"),
               lambda rc: rc == 0, timeout_s=420, interval_s=10,
               what="the guest regaining S3 reachability after the endpoint was recreated")
    assert up == 0, f"the read-only probe still cannot reach S3: {up!r}"

    inv3 = _run_phase(ssm, instance_id, _guest_script(region, bucket, key3, nonce + ":3"))
    p3 = _payload_json(inv3)
    assert inv3["ResponseCode"] == 0, (
        f"recreating the gateway endpoint must restore the path; the identical command reported "
        f"rc={inv3['ResponseCode']!r} payload={p3!r}"
    )
    sha3 = hashlib.sha256(expected3).hexdigest()
    assert p3["GETSHA"] == sha3, (
        f"the re-armed round trip returned {p3['GETSHA']!r}, expected {sha3!r}"
    )
    head3 = s3.head_object(Bucket=bucket, Key=key3)
    assert head3["ETag"].strip('"') == hashlib.md5(expected3).hexdigest(), (
        f"the re-armed object's ETag {head3['ETag']!r} is not the MD5 of the predicted bytes "
        f"({hashlib.md5(expected3).hexdigest()!r})"
    )

    keys = _list_keys(s3, bucket)
    assert sorted(keys) == sorted([key1, key3]), (
        f"exactly the two objects written while the gateway endpoint existed may be in the "
        f"bucket; it holds {sorted(keys)!r}"
    )


# ===== in-band teardown =====================================================
def _teardown(ec2, s3, iam, st) -> list:
    """Ordered teardown with the waits `ctx.on_cleanup`'s 60 s budget cannot afford. Runs every
    step, then raises naming each one that failed on anything but an already-gone code."""
    left = []

    steps: list = []

    def _step(label, fn):
        steps.append((label, fn))

    if st.get("instance"):
        _step("instance", lambda: _terminate_and_wait(ec2, st["instance"]))
    endpoints = list(st.get("iface", [])) + list(st.get("gw", []))
    if endpoints:
        _step("endpoints", lambda: _delete_endpoints(ec2, endpoints))
        _step("endpoints-deleted", lambda: _poll(
            lambda: [e for e in endpoints if _endpoint_state(ec2, e) not in ("deleted", "gone")],
            lambda pending: pending == [], timeout_s=300, interval_s=10,
            what="the VPC endpoints reporting deleted"))
    if st.get("vpc"):
        _step("eni-drain", lambda: _poll(
            lambda: _vpc_enis(ec2, st["vpc"]), lambda enis: enis == [],
            timeout_s=420, interval_s=10,
            what=f"every ENI in {st['vpc']!r} draining after the endpoints were deleted"))
    if st.get("bucket"):
        _step("bucket", lambda: _empty_and_delete_bucket(s3, st["bucket"]))
    if st.get("profile"):
        _step("instance-profile", lambda: _drop_instance_profile(iam, st["profile"], st["role"]))
    if st.get("role"):
        _step("role", lambda: _drop_role(iam, st["role"]))
    # REVERSED deliberately: the endpoint group's ingress rule names the instance group in
    # `UserIdGroupPairs`, and a security group referenced by another group's rule cannot be
    # deleted (DependencyViolation), which would strand the VPC.
    for sg in reversed(st.get("sgs", [])):
        _step(f"sg {sg}", lambda sg=sg: _retry_dependency(
            lambda: ec2.delete_security_group(GroupId=sg)))
    for rt_id, assoc in st.get("rt", []):
        _step(f"rt-assoc {assoc}", lambda a=assoc: ec2.disassociate_route_table(AssociationId=a))
        _step(f"rt {rt_id}", lambda r=rt_id: _retry_dependency(
            lambda: ec2.delete_route_table(RouteTableId=r)))
    for subnet in st.get("subnets", []):
        _step(f"subnet {subnet}", lambda s=subnet: _retry_dependency(
            lambda: ec2.delete_subnet(SubnetId=s)))
    if st.get("igw"):
        _step("igw", lambda: _detach_and_delete_igw(ec2, st["igw"], st["vpc"]))
    if st.get("vpc"):
        _step("vpc", lambda: _retry_dependency(lambda: ec2.delete_vpc(VpcId=st["vpc"])))
    if st.get("vpc"):
        _step("vpc-gone", lambda: _assert_vpc_gone(ec2, st["vpc"]))
    for label, fn in steps:
        try:
            fn()
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code not in _GONE_CODES:
                left.append(f"{label}: {code}")
        except Exception as exc:  # noqa: BLE001 - collected, raised below
            left.append(f"{label}: {exc!r}")
    if left:
        found = sys.exc_info()[1]
        raise AssertionError((f"{found!r}; " if found else "")
                             + f"teardown could not remove everything the check created: {left!r}")
    return left


# ===== helpers ===============================================================


def _assert_vpc_gone(ec2, vpc) -> None:
    """Verified absence, not a delete that returned 200: raise while DescribeVpcs still lists it."""
    still = ec2.describe_vpcs(VpcIds=[vpc])["Vpcs"]
    if still:
        raise AssertionError(f"vpc {vpc} is still describable: {still!r}")
_GONE_CODES = ("NoSuchEntity", "NoSuchBucket", "InvalidVpcID.NotFound",
               "InvalidSubnetID.NotFound", "InvalidRouteTableID.NotFound",
               "InvalidGroup.NotFound", "InvalidInternetGatewayID.NotFound",
               "InvalidInstanceID.NotFound", "InvalidVpcEndpointId.NotFound",
               "InvalidAssociationID.NotFound")


def _gone_ok(fn):
    """A cleanup step that tolerates the resource being gone already: the ordered teardown in the
    `finally` deletes the same resources first, so this second net finds most of them absent."""

    def step():
        try:
            fn()
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") not in _GONE_CODES:
                raise

    return step


def _tags_for(name):
    return [{"Key": "Name", "Value": name},
            {"Key": "sim2real", "Value": "b1-gateway-endpoint-path"},
            {"Key": "sim2real:managed", "Value": "true"}]


def _payload(seed: str, nbytes: int) -> bytes:
    """The deterministic byte generator. The guest runs a byte-identical algorithm."""
    buf = b""
    i = 0
    while len(buf) < nbytes:
        buf += hashlib.sha256((seed + ":" + str(i)).encode()).digest()
        i += 1
    return buf[:nbytes]


def _error_code(fn):
    """The ClientError code raised by fn. An unexpected SUCCESS raises, so it can never be
    confused with a code mismatch."""
    try:
        fn()
    except ClientError as exc:
        return exc.response.get("Error", {}).get("Code")
    raise AssertionError("the call was expected to be refused but it succeeded")


def _call_with_retry(fn, codes=_THROTTLE, retries=30, delay=2.0):
    last = None
    for _ in range(retries):
        try:
            return fn()
        except ClientError as exc:
            last = exc
            if exc.response.get("Error", {}).get("Code") in codes:
                time.sleep(delay)
                continue
            raise
    raise last


def _poll(probe, predicate, timeout_s, interval_s=5.0, what=""):
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"{what or 'condition'} not met within {timeout_s}s (last observed: {last!r})")
        time.sleep(interval_s)


def _holds_for(probe, predicate, seconds, interval_s=10.0, what=""):
    deadline = time.monotonic() + seconds
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if not predicate(last):
            raise AssertionError(f"{what or 'condition'} stopped holding: {last!r}")
        time.sleep(interval_s)
    return last


def _usable_zone(ec2):
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_INSTANCE_TYPE]}],
    )["InstanceTypeOfferings"]}
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert usable, (
        f"no available AZ in this region offers {_INSTANCE_TYPE}; offerings were "
        f"{sorted(offered)!r}")
    return usable[0]


def _create_subnet(ctx, ec2, st, cidr, zone, tag_name):
    subnet_id = ec2.create_subnet(
        VpcId=st["vpc"], CidrBlock=cidr, AvailabilityZone=zone,
        TagSpecifications=[{"ResourceType": "subnet", "Tags": _tags_for(tag_name)}],
    )["Subnet"]["SubnetId"]
    st["subnets"].append(subnet_id)
    ctx.on_cleanup(_gone_ok(lambda: ec2.delete_subnet(SubnetId=subnet_id)))
    return subnet_id


def _create_route_table(ctx, ec2, st, subnet_id, tag_name):
    rt_id = ec2.create_route_table(
        VpcId=st["vpc"],
        TagSpecifications=[{"ResourceType": "route-table", "Tags": _tags_for(tag_name)}],
    )["RouteTable"]["RouteTableId"]
    ctx.on_cleanup(_gone_ok(lambda: ec2.delete_route_table(RouteTableId=rt_id)))
    assoc = ec2.associate_route_table(RouteTableId=rt_id, SubnetId=subnet_id)["AssociationId"]
    st["rt"].append((rt_id, assoc))
    ctx.on_cleanup(_gone_ok(lambda: ec2.disassociate_route_table(AssociationId=assoc)))
    return rt_id


def _create_gateway_endpoint(ctx, ec2, st, name):
    ep = ec2.create_vpc_endpoint(
        VpcEndpointType="Gateway", VpcId=st["vpc"],
        ServiceName=f"com.amazonaws.{st['region']}.s3", RouteTableIds=[st["private_rt"]],
        TagSpecifications=[{"ResourceType": "vpc-endpoint", "Tags": _tags_for(name + "-s3-gw")}],
    )["VpcEndpoint"]["VpcEndpointId"]
    ctx.on_cleanup(_gone_ok(lambda: ec2.delete_vpc_endpoints(VpcEndpointIds=[ep])))
    return ep


def _endpoint_state(ec2, endpoint_id):
    try:
        eps = ec2.describe_vpc_endpoints(VpcEndpointIds=[endpoint_id])["VpcEndpoints"]
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "InvalidVpcEndpointId.NotFound":
            return "gone"
        raise
    return eps[0]["State"] if eps else "gone"


def _delete_endpoints(ec2, endpoint_ids):
    resp = ec2.delete_vpc_endpoints(VpcEndpointIds=list(endpoint_ids))
    bad = [u for u in resp.get("Unsuccessful", [])
           if u.get("Error", {}).get("Code") != "InvalidVpcEndpointId.NotFound"]
    assert bad == [], f"DeleteVpcEndpoints refused: {bad!r}"


def _vpc_enis(ec2, vpc_id):
    return [e["NetworkInterfaceId"] for e in ec2.describe_network_interfaces(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}])["NetworkInterfaces"]]


def _route_table(ec2, rt_id):
    return ec2.describe_route_tables(RouteTableIds=[rt_id])["RouteTables"][0]


def _retry_dependency(fn, timeout_s=240, interval_s=10):
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code == "DependencyViolation" and time.monotonic() < deadline:
                time.sleep(interval_s)
                continue
            raise


def _detach_and_delete_igw(ec2, igw_id, vpc_id):
    try:
        ec2.detach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "Gateway.NotAttached":
            raise
    _retry_dependency(lambda: ec2.delete_internet_gateway(InternetGatewayId=igw_id))


def _empty_and_delete_bucket(s3, bucket):
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        victims = [{"Key": o["Key"], "VersionId": o["VersionId"]}
                   for o in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if victims:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": victims})
    s3.delete_bucket(Bucket=bucket)


def _list_keys(s3, bucket):
    keys = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys += [o["Key"] for o in page.get("Contents", [])]
    return keys


def _create_instance_role(ctx, iam, role_name, bucket):
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
         "Action": "sts:AssumeRole"}]}
    iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                    Description="sim2real b1 gateway-endpoint path",
                    Tags=[{"Key": "sim2real", "Value": "b1-gateway-endpoint-path"}])
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=role_name)))
    iam.attach_role_policy(RoleName=role_name, PolicyArn=_SSM_CORE_POLICY)
    ctx.on_cleanup(_gone_ok(lambda: iam.detach_role_policy(RoleName=role_name,
                                                  PolicyArn=_SSM_CORE_POLICY)))
    iam.put_role_policy(RoleName=role_name, PolicyName="s3-scope", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": ["s3:PutObject", "s3:GetObject"],
             "Resource": f"arn:aws:s3:::{bucket}/*"},
            {"Effect": "Allow", "Action": ["s3:ListBucket"],
             "Resource": f"arn:aws:s3:::{bucket}"}]}))
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="s3-scope")))
    iam.create_instance_profile(
        InstanceProfileName=role_name,
        Tags=[{"Key": "sim2real", "Value": "b1-gateway-endpoint-path"}])
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_instance_profile(InstanceProfileName=role_name)))
    iam.add_role_to_instance_profile(InstanceProfileName=role_name, RoleName=role_name)
    ctx.on_cleanup(_gone_ok(lambda: iam.remove_role_from_instance_profile(
        InstanceProfileName=role_name, RoleName=role_name)))
    # IAM exposes no "this role is usable" condition to poll. Correctness comes entirely from
    # RunInstances' own bounded retry on InvalidParameterValue, below -- no separate wait here.


def _drop_instance_profile(iam, profile_name, role_name):
    for attempt in range(10):
        try:
            iam.remove_role_from_instance_profile(
                InstanceProfileName=profile_name, RoleName=role_name)
            break
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "NoSuchEntity":
                break
            if attempt == 9:
                raise
            time.sleep(5)
    iam.delete_instance_profile(InstanceProfileName=profile_name)


def _drop_role(iam, role_name):
    for detach in (lambda: iam.detach_role_policy(RoleName=role_name,
                                                  PolicyArn=_SSM_CORE_POLICY),
                   lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="s3-scope")):
        try:
            detach()
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != "NoSuchEntity":
                raise
    for attempt in range(10):
        try:
            iam.delete_role(RoleName=role_name)
            return
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "DeleteConflict" and attempt < 9:
                time.sleep(5)
                continue
            raise


def _terminate_and_wait(ec2, instance_id, timeout_s=420):
    ec2.terminate_instances(InstanceIds=[instance_id])
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        states = [i["State"]["Name"]
                  for r in _call_with_retry(
                      lambda: ec2.describe_instances(InstanceIds=[instance_id]),
                      codes=_THROTTLE + ("InvalidInstanceID.NotFound",),
                      retries=12, delay=5.0)["Reservations"]
                  for i in r["Instances"]]
        if all(s == "terminated" for s in states):
            return
        time.sleep(2)
    raise AssertionError(f"instance {instance_id} never reached terminated within {timeout_s}s")


def _agent_view(ssm, instance_id):
    for page in ssm.get_paginator("describe_instance_information").paginate():
        for info in page["InstanceInformationList"]:
            if info.get("InstanceId") == instance_id:
                return info
    return None


def _run_phase(ssm, instance_id, script, timeout_s=420):
    sent = _call_with_retry(lambda: ssm.send_command(
        InstanceIds=[instance_id], DocumentName="AWS-RunShellScript",
        Parameters={"commands": [script]}, TimeoutSeconds=600,
        Comment="sim2real b1 gateway endpoint arm"))
    command_id = sent["Command"]["CommandId"]

    def _inv():
        try:
            return ssm.get_command_invocation(CommandId=command_id, InstanceId=instance_id)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "InvocationDoesNotExist":
                return None
            raise

    return _poll(_inv, lambda i: i is not None and i.get("Status") in _TERMINAL,
                 timeout_s=timeout_s, interval_s=5.0,
                 what=f"invocation {command_id} reaching a terminal status")


def _payload_json(inv):
    lines = [ln for ln in inv["StandardOutputContent"].splitlines() if ln.strip()]
    assert lines, (
        f"the guest reported no stdout at all: {inv.get('StatusDetails')!r} "
        f"stderr={inv.get('StandardErrorContent')!r}")
    return json.loads(lines[-1])


def _probe_script(region, bucket):
    """A read-only reachability probe. It creates nothing, so a probe that succeeds while the
    data plane is still converging cannot pollute the bucket-contents assertion."""
    return (
        "set -uo pipefail\n"
        f"export AWS_DEFAULT_REGION={region}\n"
        "export AWS_MAX_ATTEMPTS=1\n"
        f"aws s3api head-bucket --bucket {bucket} --cli-connect-timeout 10 "
        "--cli-read-timeout 15 >/dev/null 2>/tmp/probe.err\n"
        "RC=$?\n"
        "tail -c 300 /tmp/probe.err\n"
        "exit $RC\n"
    )


def _guest_script(region, bucket, key, seed):
    return f"""set -uo pipefail
export AWS_DEFAULT_REGION={region}
export AWS_MAX_ATTEMPTS=1
TOKEN=$(curl -sS -X PUT "http://169.254.169.254/latest/api/token" \
-H "X-aws-ec2-metadata-token-ttl-seconds: 300")
IMDSV1=$(curl -s -m 5 -o /dev/null -w '%{{http_code}}' \
http://169.254.169.254/latest/meta-data/instance-id || true)
IID=$(curl -sS -H "X-aws-ec2-metadata-token: $TOKEN" \
http://169.254.169.254/latest/meta-data/instance-id)
python3 - <<'GENEOF' > /tmp/payload
import hashlib, sys
buf = b""
i = 0
while len(buf) < {_PAYLOAD_BYTES}:
    buf += hashlib.sha256(("{seed}" + ":" + str(i)).encode()).digest()
    i += 1
sys.stdout.buffer.write(buf[:{_PAYLOAD_BYTES}])
GENEOF
PUTSHA=$(sha256sum /tmp/payload | cut -d" " -f1)
aws s3api put-object --bucket {bucket} --key {key} --body /tmp/payload \
--cli-connect-timeout 10 --cli-read-timeout 20 >/tmp/put.out 2>/tmp/put.err
PUTRC=$?
aws s3api get-object --bucket {bucket} --key {key} /tmp/dl \
--cli-connect-timeout 10 --cli-read-timeout 20 >/tmp/get.out 2>/tmp/get.err
GETRC=$?
GETSHA=$(sha256sum /tmp/dl 2>/dev/null | cut -d" " -f1 || true)
INET=$(curl -s -m 8 -o /dev/null -w '%{{http_code}}' https://checkip.amazonaws.com || true)
export IMDSV1 IID PUTSHA PUTRC GETRC GETSHA INET
python3 - <<'JEOF'
import json, os
d = {{k: os.environ.get(k, "") for k in
      ("IMDSV1", "IID", "PUTSHA", "PUTRC", "GETRC", "GETSHA", "INET")}}
for field, path in (("put_stderr", "/tmp/put.err"), ("get_stderr", "/tmp/get.err")):
    try:
        with open(path) as fh:
            d[field] = fh.read()[-600:]
    except OSError:
        d[field] = ""
print(json.dumps(d))
JEOF
exit $PUTRC
"""


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
