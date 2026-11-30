"""vscan-public-exposure-derivation-selects-only-the-host-with-a-public-ip."""
from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vscan-public-exposure-derivation-selects-only-the-host-with-a-public-ip"
GROUP = "public-exposure"
SERVICES = ["ec2"]

# _poll / _call_with_retry / the network, instance-profile and Run Command builders.

_INSTANCE_TYPE = "t3.micro"
_SSM_CORE_POLICY = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
_AL2_LATEST_PARAM = "/aws/service/ami-amazon-linux-latest/amzn2-ami-hvm-x86_64-gp2"
_AL2_NAME_GLOB = "amzn2-ami-hvm-2.0.*-x86_64-gp2"
_THROTTLE = ("Throttling", "ThrottlingException", "RequestLimitExceeded", "TooManyUpdates")
_TERMINAL = ("Success", "Cancelled", "TimedOut", "Failed", "Cancelling")
#: Deadline for an SSM agent on a fresh host to report Online. Declared above 300 s so the suite's
#: per-check budget is lifted; a host that never registers is a FAILURE.
_SSM_ONLINE_DEADLINE_S = 600


def _code(exc):
    return exc.response.get("Error", {}).get("Code")


def _call_with_retry(fn, codes=_THROTTLE, retries=40, delay=5.0):
    """Retry ONLY the named refusals (throttling, a fresh instance profile not yet usable)."""
    last = None
    for _ in range(retries):
        try:
            return fn()
        except ClientError as exc:
            last = exc
            if _code(exc) in codes:
                time.sleep(delay)
                continue
            raise
    raise last


def _poll(probe, predicate, timeout_s, interval_s=5.0, what=""):
    """Poll probe() until predicate(result); AssertionError on timeout."""
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"{what or 'condition'} not met within {timeout_s}s (last observed: {last!r})"
            )
        time.sleep(interval_s)


def _delete_with_retry(fn, *, gone=(), busy=("DependencyViolation", "InvalidParameterDependency"),
                       attempts=40, delay=5.0):
    """Delete, tolerating 'already gone' and retrying 'still referenced'."""
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            code = _code(exc)
            if code in gone:
                return None
            if code in busy and attempt < attempts - 1:
                time.sleep(delay)
                continue
            raise


def _usable_az(ec2, instance_type=_INSTANCE_TYPE):
    """An AZ that is BOTH 'available' and offers instance_type — neither call answers both."""
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [instance_type]}],
    )["InstanceTypeOfferings"]}
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert usable, f"no available AZ offers {instance_type!r}; offerings were {sorted(offered)!r}"
    return usable[0]


def _network(ctx, scenario, *, public=True, dns_hostnames=True, cidr="10.173.0.0/16",
             subnet_cidr="10.173.1.0/24"):
    """A dedicated VPC with one subnet, an explicit route table and an egress-only security group.

    public=True is the shape CDK's `ec2.Vpc` with one PUBLIC subnetConfiguration synthesises: an
    internet gateway, 0.0.0.0/0 -> IGW on the subnet's explicit route table, MapPublicIpOnLaunch.
    public=False builds no gateway at all — internet gateways are a 5-per-region quota, and a claim
    that never leaves the VPC should not spend one. Every resource is tagged in its create call."""
    ec2 = ctx.client("ec2")
    tag = [{"Key": "sim2real", "Value": scenario}]
    az = _usable_az(ec2)

    vpc_id = ec2.create_vpc(
        CidrBlock=cidr, TagSpecifications=[{"ResourceType": "vpc", "Tags": tag}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _delete_with_retry(lambda: ec2.delete_vpc(VpcId=vpc_id),
                                              gone=("InvalidVpcID.NotFound",)))
    if dns_hostnames:
        ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsHostnames={"Value": True})

    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock=subnet_cidr, AvailabilityZone=az,
        TagSpecifications=[{"ResourceType": "subnet", "Tags": tag}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _delete_with_retry(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                                              gone=("InvalidSubnetID.NotFound",)))
    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-vscan-"), VpcId=vpc_id,
        Description="sim2real vscan egress only",
        TagSpecifications=[{"ResourceType": "security-group", "Tags": tag}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _delete_with_retry(lambda: ec2.delete_security_group(GroupId=sg_id),
                                              gone=("InvalidGroup.NotFound",)))
    rtb_id = ec2.create_route_table(
        VpcId=vpc_id, TagSpecifications=[{"ResourceType": "route-table", "Tags": tag}],
    )["RouteTable"]["RouteTableId"]
    ctx.on_cleanup(lambda: _delete_with_retry(lambda: ec2.delete_route_table(RouteTableId=rtb_id),
                                              gone=("InvalidRouteTableID.NotFound",)))
    assoc_id = ec2.associate_route_table(RouteTableId=rtb_id, SubnetId=subnet_id)["AssociationId"]
    ctx.on_cleanup(lambda: _delete_with_retry(
        lambda: ec2.disassociate_route_table(AssociationId=assoc_id),
        gone=("InvalidAssociationID.NotFound",)))
    net = {"vpc": vpc_id, "subnet": subnet_id, "sg": sg_id, "az": az, "igw": None, "rtb": rtb_id}
    if not public:
        return net

    igw_id = ec2.create_internet_gateway(
        TagSpecifications=[{"ResourceType": "internet-gateway", "Tags": tag}],
    )["InternetGateway"]["InternetGatewayId"]

    def _drop_igw():
        _delete_with_retry(
            lambda: ec2.detach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id),
            gone=("Gateway.NotAttached", "InvalidInternetGatewayID.NotFound",
                  "InvalidVpcID.NotFound"))
        _delete_with_retry(lambda: ec2.delete_internet_gateway(InternetGatewayId=igw_id),
                           gone=("InvalidInternetGatewayID.NotFound",))

    ctx.on_cleanup(_drop_igw)
    ec2.attach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id)
    ec2.create_route(RouteTableId=rtb_id, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw_id)
    ec2.modify_subnet_attribute(SubnetId=subnet_id, MapPublicIpOnLaunch={"Value": True})
    net["igw"] = igw_id
    return net


def _instance_profile(ctx, scenario):
    """An instance profile whose role carries AmazonSSMManagedInstanceCore."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-vscan-")
    trust = ('{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":'
             '{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}]}')
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=trust,
                    Description="sim2real vscan managed instance role",
                    Tags=[{"Key": "sim2real", "Value": scenario}])

    def _drop_role():
        try:
            iam.detach_role_policy(RoleName=name, PolicyArn=_SSM_CORE_POLICY)
        except ClientError as exc:
            if _code(exc) != "NoSuchEntity":
                raise
        _delete_with_retry(lambda: iam.delete_role(RoleName=name),
                           gone=("NoSuchEntity",), busy=("DeleteConflict",))

    ctx.on_cleanup(_drop_role)
    iam.attach_role_policy(RoleName=name, PolicyArn=_SSM_CORE_POLICY)
    iam.create_instance_profile(InstanceProfileName=name,
                                Tags=[{"Key": "sim2real", "Value": scenario}])

    def _drop_profile():
        _delete_with_retry(lambda: iam.remove_role_from_instance_profile(
            InstanceProfileName=name, RoleName=name), gone=("NoSuchEntity",),
            busy=("DeleteConflict",))
        _delete_with_retry(lambda: iam.delete_instance_profile(InstanceProfileName=name),
                           gone=("NoSuchEntity",), busy=("DeleteConflict",))

    ctx.on_cleanup(_drop_profile)
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)
    return name


def _ts(value):
    """An EC2 ISO-8601 timestamp ('2025-07-01T00:00:00.000Z') as an aware datetime."""
    return datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))


def _deprecated_al2_ami(ec2):
    """A DEPRECATED Amazon Linux 2 AMI, resolved the way a caller who knows it is deprecated must:
    DescribeImages with IncludeDeprecated=True, because the default listing hides it.

    Rather than pin a region-specific id (an AL2 build CDK can no longer look up by name), the
    check derives one, so it runs in any region: among Amazon-owned
    amzn2-ami-hvm-*-x86_64-gp2 images whose DeprecationTime has passed, the newest one created
    between 300 and 540 days ago — old enough that its bundled SSM agent has been superseded, new
    enough to still boot and register.
    """
    now = datetime.datetime.now(datetime.timezone.utc)
    images = ec2.describe_images(
        Owners=["amazon"], IncludeDeprecated=True,
        Filters=[{"Name": "name", "Values": [_AL2_NAME_GLOB]},
                 {"Name": "state", "Values": ["available"]}])["Images"]
    picked = [i for i in images
              if i.get("DeprecationTime") and _ts(i["DeprecationTime"]) < now
              and 300 <= (now - _ts(i["CreationDate"])).days <= 540]
    assert picked, (
        f"no deprecated Amazon Linux 2 AMI created 300-540 days ago in this region; IncludeDeprecated "
        f"listed {len(images)} {_AL2_NAME_GLOB!r} images"
    )
    return max(picked, key=lambda i: i["CreationDate"])


def _instance(ec2, instance_id):
    try:
        resv = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    except ClientError as exc:
        if _code(exc) == "InvalidInstanceID.NotFound":
            return None
        raise
    if not resv or not resv[0].get("Instances"):
        return None
    return resv[0]["Instances"][0]


def _state(ec2, instance_id):
    inst = _instance(ec2, instance_id)
    return "__gone__" if inst is None else inst["State"]["Name"]


def _terminate_and_wait(ec2, instance_id, timeout_s=600):
    """Terminate and wait for 'terminated' — the subnet, group and VPC deletions depend on it."""
    try:
        _call_with_retry(lambda: ec2.terminate_instances(InstanceIds=[instance_id]))
    except ClientError as exc:
        if _code(exc) != "InvalidInstanceID.NotFound":
            raise
        return
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if _state(ec2, instance_id) in ("terminated", "__gone__"):
            return
        time.sleep(5)
    raise AssertionError(f"instance {instance_id} did not reach 'terminated' in {timeout_s}s")


def _launch(ctx, *, ami, subnet_id, sg_id, scenario, profile_name=None, **extra):
    """RunInstances with the instance AND its volumes tagged at launch; cleanup registered by the
    caller immediately after. InvalidParameterValue is retried because a fresh instance profile is
    not usable by RunInstances for several seconds after AddRoleToInstanceProfile."""
    ec2 = ctx.client("ec2")
    tag = [{"Key": "sim2real", "Value": scenario}]
    kw = dict(extra)
    if profile_name is not None:
        kw["IamInstanceProfile"] = {"Name": profile_name}
    resv = _call_with_retry(
        lambda: ec2.run_instances(
            ImageId=ami, InstanceType=_INSTANCE_TYPE, MinCount=1, MaxCount=1,
            SubnetId=subnet_id, SecurityGroupIds=[sg_id],
            TagSpecifications=[{"ResourceType": rt, "Tags": tag} for rt in ("instance", "volume")],
            **kw),
        codes=_THROTTLE + ("InvalidParameterValue",), retries=40, delay=5.0)
    return resv["Instances"][0]


def _info(ctx, instance_id):
    """The instance's SSM InstanceInformation row, or None — filtered server-side, then matched."""
    rows = ctx.client("ssm").describe_instance_information(
        Filters=[{"Key": "InstanceIds", "Values": [instance_id]}])["InstanceInformationList"]
    rows = [r for r in rows if r.get("InstanceId") == instance_id]
    return rows[0] if rows else None


def _wait_online(ctx, instance_id, timeout_s=_SSM_ONLINE_DEADLINE_S):
    """Wait for the SSM agent on this host to report Online. Never registering is a FAIL."""
    return _poll(lambda: _info(ctx, instance_id),
                 lambda i: i is not None and i.get("PingStatus") == "Online",
                 timeout_s=timeout_s, interval_s=10.0,
                 what=f"the SSM agent on {instance_id} coming Online")


def _run_shell(ctx, instance_id, commands, *, what, timeout_s=420):
    """Send commands to the guest and return the terminal invocation record."""
    ssm = ctx.client("ssm")
    sent = _call_with_retry(lambda: ssm.send_command(
        InstanceIds=[instance_id], DocumentName="AWS-RunShellScript",
        Parameters={"commands": commands}, TimeoutSeconds=300,
        Comment="sim2real vscan probe"))
    command_id = sent["Command"]["CommandId"]

    def _inv():
        try:
            return ssm.get_command_invocation(CommandId=command_id, InstanceId=instance_id)
        except ClientError as exc:
            if _code(exc) == "InvocationDoesNotExist":
                return None
            raise

    return _poll(_inv, lambda i: i is not None and i.get("Status") in _TERMINAL,
                 timeout_s=timeout_s, interval_s=5.0,
                 what=f"{what}: invocation {command_id} reaching a terminal status")


def _marker(stdout, marker):
    """The text after `marker` on the LAST line that starts with it, or None."""
    value = None
    for line in stdout.splitlines():
        if line.startswith(marker + " "):
            value = line[len(marker) + 1:].strip()
        elif line.strip() == marker:
            value = ""
    return value


def _version_key(v):
    """'3.3.1142.0' -> (3, 3, 1142, 0), for ordering agent versions numerically, not lexically."""
    return tuple(int(p) for p in v.split("."))


def _exposed(ec2, instance, igw_by_filter):
    """The task's 'public IP exposure' predicate over one instance: a public IP, AND its subnet's
    explicitly associated route table sends 0.0.0.0/0 to an ACTIVE route whose target is the
    internet gateway attached to its VPC. Returns (verdict, route target)."""
    target = None
    for table in ec2.describe_route_tables(Filters=[
            {"Name": "association.subnet-id", "Values": [instance["SubnetId"]]}])["RouteTables"]:
        for route in table["Routes"]:
            if route.get("DestinationCidrBlock") == "0.0.0.0/0" and route.get("State") == "active":
                target = route.get("GatewayId")
    return bool(instance.get("PublicIpAddress")) and target is not None \
        and target in igw_by_filter, target


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A default-launched host in a public subnet is exposed: PublicIpAddress set, PublicDnsName
    encoding it, route resolving to the attached IGW. A sibling with AssociatePublicIpAddress=false,
    same subnet and route, is not — isolating whether derivation honors the per-interface flag.
    """
    scenario = "vscan-exposure"
    ec2 = ctx.client("ec2")
    net = _network(ctx, scenario)
    ami = ctx.client("ssm").get_parameter(Name=_AL2_LATEST_PARAM)["Parameter"]["Value"]

    public = _launch(ctx, ami=ami, subnet_id=net["subnet"], sg_id=net["sg"],
                     scenario=scenario)["InstanceId"]
    ctx.on_cleanup(lambda: _terminate_and_wait(ec2, public))
    tag = [{"Key": "sim2real", "Value": scenario}]
    private = _call_with_retry(lambda: ec2.run_instances(
        ImageId=ami, InstanceType=_INSTANCE_TYPE, MinCount=1, MaxCount=1,
        NetworkInterfaces=[{"DeviceIndex": 0, "SubnetId": net["subnet"], "Groups": [net["sg"]],
                            "AssociatePublicIpAddress": False}],
        TagSpecifications=[{"ResourceType": rt, "Tags": tag} for rt in ("instance", "volume")],
    ))["Instances"][0]["InstanceId"]
    ctx.on_cleanup(lambda: _terminate_and_wait(ec2, private))

    hosts = {}
    for label, iid in (("public", public), ("private", private)):
        hosts[label] = _poll(lambda i=iid: _instance(ec2, i),
                             lambda i: i is not None and i["State"]["Name"] == "running",
                             timeout_s=300, what=f"{label} host {iid} running")

    igws = [g["InternetGatewayId"] for g in ec2.describe_internet_gateways(
        Filters=[{"Name": "attachment.vpc-id", "Values": [net["vpc"]]}])["InternetGateways"]]
    assert igws == [net["igw"]], f"attachment.vpc-id must name exactly {net['igw']!r}, got {igws!r}"

    pub = hosts["public"]
    ip = pub.get("PublicIpAddress") or ""
    assert ip.count(".") == 3, f"the default-launched host must get a public IPv4, got {ip!r}"
    dns = pub.get("PublicDnsName") or ""
    assert dns.startswith("ec2-" + ip.replace(".", "-") + "."), (
        f"PublicDnsName must encode {ip!r} as its first label, got {dns!r}"
    )
    verdict, target = _exposed(ec2, pub, igws)
    assert (verdict, target) == (True, net["igw"]), (
        f"the public host must be exposed through {net['igw']!r}; derived {(verdict, target)!r}"
    )

    priv = hosts["private"]
    assert "PublicIpAddress" not in priv, (
        f"AssociatePublicIpAddress=false must leave no PublicIpAddress, got {priv.get('PublicIpAddress')!r}"
    )
    assert priv.get("PublicDnsName") == "", f"the private host's PublicDnsName is {priv.get('PublicDnsName')!r}"
    assert priv["SubnetId"] == pub["SubnetId"], "both hosts must share the one public subnet"
    verdict, target = _exposed(ec2, priv, igws)
    assert (verdict, target) == (False, net["igw"]), (
        f"same subnet and route, no public IP: the private host must NOT be exposed; derived "
        f"{(verdict, target)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
