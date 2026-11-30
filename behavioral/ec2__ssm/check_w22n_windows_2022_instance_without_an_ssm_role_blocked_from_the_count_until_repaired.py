"""w22n-windows-2022-instance-without-an-ssm-role-blocked-from-the-count-until-repaired."""
from __future__ import annotations

import json
import sys
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "w22n-windows-2022-instance-without-an-ssm-role-blocked-from-the-count-until-repaired"
GROUP = "managed-node-derivation"
SERVICES = ["ec2", "ssm"]

#: Windows status checks to pass (the barrier proving the unmanaged guest is fully booted).
_BOOTED_DEADLINE_S = 900


@tags("axis:negative-delivery", "cap:c5", "concern:negative-classes", "concern:e2e",
      "plane:control")
def run(ctx) -> None:
    """A booted Windows 2022 instance with no instance profile stays out of
    DescribeInstanceInformation and the 2022 count; after associating the profile and rebooting
    it registers (count 1 -> 2).
    """
    ssm = ctx.client("ssm")
    ec2 = ctx.client("ec2")
    roles = ("windows-2022-full", "windows-2022-core")
    # The Core edition boots with no profile; it reports the same 2022 caption once managed.
    fleet = _launch_fleet(ctx, roles, without_profile=("windows-2022-core",))
    ids = fleet["ids"]
    control, broken = ids["windows-2022-full"], ids["windows-2022-core"]

    _wait_registered(ssm, [control], what="the control node", ctx=ctx)

    def _booted():
        st = ec2.describe_instance_status(InstanceIds=[broken])["InstanceStatuses"]
        return st[0]["InstanceStatus"]["Status"] if st else "absent"

    # A barrier, not a sleep: the guest is proven booted before its absence is asserted.
    status = _poll(_booted, lambda s: s == "ok", timeout_s=_BOOTED_DEADLINE_S, interval_s=2.0,
                   what=f"unmanaged instance {broken} passing its instance status check", ctx=ctx)
    assert status == "ok", status

    described = ec2.describe_instances(InstanceIds=[broken])["Reservations"][0]["Instances"][0]
    assert described.get("Platform") == "windows", described.get("Platform")
    assert "IamInstanceProfile" not in described, (
        f"the broken instance must carry no instance profile, got "
        f"{described.get('IamInstanceProfile')!r}"
    )

    infos = _node_infos(ssm, ids.values())
    assert sorted(infos) == [control], (
        f"only the control is a managed node; DescribeInstanceInformation lists {sorted(infos)!r} "
        f"although {broken} has no role its agent could assume"
    )
    count = [i for i in infos.values() if _is_windows_2022(i)]
    assert [i["InstanceId"] for i in count] == [control], count

    # --- repair the one broken thing, and the same instance must register ----
    _call_with_retry(lambda: ec2.associate_iam_instance_profile(
        IamInstanceProfile={"Name": fleet["profile"]["name"]}, InstanceId=broken))
    _poll(
        lambda: ec2.describe_iam_instance_profile_associations(
            Filters=[{"Name": "instance-id", "Values": [broken]}]
        )["IamInstanceProfileAssociations"],
        lambda a: bool(a) and a[0]["State"] == "associated",
        timeout_s=300, what=f"profile association on {broken}", ctx=ctx,
    )
    # Associating the profile alone did not register the agent within 12 minutes; a reboot did.
    ec2.reboot_instances(InstanceIds=[broken])
    repaired = _wait_registered(ssm, ids.values(), what="the repaired fleet", ctx=ctx)
    assert repaired[broken]["PlatformName"] == "Microsoft Windows Server 2022 Datacenter", (
        repaired[broken]
    )
    after = sorted(i["InstanceId"] for i in repaired.values() if _is_windows_2022(i))
    assert after == sorted([control, broken]), (
        f"after the repair both 2022 instances must count, got {after!r}"
    )


# An own VPC with an internet route (the agent must reach the SSM endpoints to register), an
# instance profile granting only AmazonSSMManagedInstanceCore, and a termination per launch.
_SSM_CORE_POLICY = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"

#: The public AMI aliases each instance boots. Resolved at run time, never pinned: an AMI id is a
#: per-region, per-month value, while the alias is the stable name AWS publishes.
_AMI_PARAMS = {
    "windows-2022-full": "/aws/service/ami-windows-latest/Windows_Server-2022-English-Full-Base",
    "windows-2022-core": "/aws/service/ami-windows-latest/Windows_Server-2022-English-Core-Base",
    "windows-2019-full": "/aws/service/ami-windows-latest/Windows_Server-2019-English-Full-Base",
    "amazon-linux-2023": "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64",
}
_WINDOWS_TYPE = "t3.medium"
_LINUX_TYPE = "t3.micro"

#: Agent registration after launch. Measured on real AWS: Windows Server 2022 registered in about
#: 70 s, 2019 in about 150 s; a node that never registers is a FAIL.
_REGISTER_DEADLINE_S = 900

_THROTTLE = ("Throttling", "ThrottlingException", "RequestLimitExceeded", "TooManyUpdates")


def _is_windows_2022(info) -> bool:
    """PlatformType == 'Windows' && contains(PlatformName, '2022')."""
    return info.get("PlatformType") == "Windows" and "2022" in (info.get("PlatformName") or "")


def _error_code(fn):
    """Call fn(); return its botocore error code. An unexpected SUCCESS raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError(f"real AWS refuses this call, but it SUCCEEDED and returned {result!r}")


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s so the poll fails
    with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


def _poll(probe, predicate, timeout_s, interval_s=1.0, what="", *, ctx):
    timeout_s = _budget_s(ctx, timeout_s)
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            if _budget_spent(ctx):
                raise TimeoutError(f"{what or 'condition'}: the run budget ended first; not graded")
            raise AssertionError(
                f"{what or 'condition'} not met within {timeout_s:.0f}s (last observed: {last!r})"
            )
        time.sleep(min(interval_s, max(0.0, deadline - time.monotonic())))


def _call_with_retry(fn, codes=_THROTTLE, retries=75, delay=2.0):
    """Retry one SPECIFIC refusal (throttling, or a fresh instance profile RunInstances cannot yet
    resolve), bounded."""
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


def _retry_delete(fn, codes=("DependencyViolation", "InvalidParameterValue", "DeleteConflict"),
                  attempts=150, delay=2.0):
    """Deletes that only succeed once a reference is released: retry, then raise the last
    failure."""
    last = None
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            last = exc
            code = exc.response.get("Error", {}).get("Code", "")
            if code.endswith(".NotFound") or code in ("NoSuchEntity", "InvalidGroup.NotFound"):
                return None
            if code in codes and attempt < attempts - 1:
                time.sleep(delay)
                continue
            break
    raise RuntimeError(f"delete failed: {last}")


def _tag_spec(ctx, tok, resource_types, role=None):
    """Name/sim2real tags (plus the role); the `sim2real` value also scopes every server-side tag
    filter to this run's instances."""
    tags_ = [{"Key": "Name", "Value": f"{tok}-{role}" if role else tok},
             {"Key": "sim2real", "Value": tok}]
    if role:
        tags_.append({"Key": "fleet-role", "Value": role})
    return [{"ResourceType": rt, "Tags": list(tags_)} for rt in resource_types]


def _usable_az(ec2, instance_types):
    """An available AZ offering every instance type the run uses. A hardcoded AZ name is a
    different physical zone in another account."""
    offered = None
    for itype in instance_types:
        here = {
            o["Location"]
            for o in ec2.describe_instance_type_offerings(
                LocationType="availability-zone",
                Filters=[{"Name": "instance-type", "Values": [itype]}],
            )["InstanceTypeOfferings"]
        }
        offered = here if offered is None else offered & here
    available = {
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
    }
    usable = sorted((offered or set()) & available)
    assert usable, (
        f"no available AZ offers all of {instance_types!r}; offered {sorted(offered or ())!r}, "
        f"available {sorted(available)!r}"
    )
    return usable[0]


def _public_network(ctx, ec2, az, tok):
    """VPC, public subnet, internet route and an ingress-free security group, all created here: the
    SSM agent must reach the SSM endpoints to register, and an ambient default VPC is account
    configuration this check must not depend on."""
    vpc = ec2.create_vpc(
        CidrBlock="10.88.0.0/16", TagSpecifications=_tag_spec(ctx, tok, ("vpc",)),
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _retry_delete(lambda: ec2.delete_vpc(VpcId=vpc)))
    ec2.modify_vpc_attribute(VpcId=vpc, EnableDnsHostnames={"Value": True})

    igw = ec2.create_internet_gateway(
        TagSpecifications=_tag_spec(ctx, tok, ("internet-gateway",)),
    )["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(lambda: _retry_delete(lambda: ec2.delete_internet_gateway(
        InternetGatewayId=igw)))
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
    ctx.on_cleanup(lambda: _retry_delete(lambda: ec2.detach_internet_gateway(
        InternetGatewayId=igw, VpcId=vpc)))

    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.88.1.0/24", AvailabilityZone=az,
        TagSpecifications=_tag_spec(ctx, tok, ("subnet",)),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _retry_delete(lambda: ec2.delete_subnet(SubnetId=subnet)))
    ec2.modify_subnet_attribute(SubnetId=subnet, MapPublicIpOnLaunch={"Value": True})

    table = ec2.create_route_table(
        VpcId=vpc, TagSpecifications=_tag_spec(ctx, tok, ("route-table",)),
    )["RouteTable"]["RouteTableId"]
    ctx.on_cleanup(lambda: _retry_delete(lambda: ec2.delete_route_table(RouteTableId=table)))
    ec2.create_route(RouteTableId=table, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw)
    assoc = ec2.associate_route_table(RouteTableId=table, SubnetId=subnet)["AssociationId"]
    ctx.on_cleanup(lambda: _retry_delete(lambda: ec2.disassociate_route_table(
        AssociationId=assoc)))

    group = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-w22n-sg-"), Description="sim2real w22n managed nodes",
        VpcId=vpc, TagSpecifications=_tag_spec(ctx, tok, ("security-group",)),
    )["GroupId"]
    ctx.on_cleanup(lambda: _retry_delete(lambda: ec2.delete_security_group(GroupId=group)))
    return {"vpc_id": vpc, "subnet_id": subnet, "group_id": group}


def _ssm_instance_profile(ctx, iam, tok):
    """An instance profile granting only AmazonSSMManagedInstanceCore, torn down in the order IAM
    requires (a role still held by a profile cannot be deleted)."""
    name = ctx.unique_name("sim2real-w22n-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                    Description="sim2real w22n managed-node role",
                    Tags=[{"Key": "sim2real", "Value": tok}])

    def _drop_role():
        _retry_delete(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_SSM_CORE_POLICY))
        _retry_delete(lambda: iam.delete_role(RoleName=name))
    ctx.on_cleanup(_drop_role)
    iam.attach_role_policy(RoleName=name, PolicyArn=_SSM_CORE_POLICY)

    profile = iam.create_instance_profile(
        InstanceProfileName=name, Tags=[{"Key": "sim2real", "Value": tok}]
    )["InstanceProfile"]

    def _drop_profile():
        _retry_delete(lambda: iam.remove_role_from_instance_profile(
            InstanceProfileName=name, RoleName=name))
        _retry_delete(lambda: iam.delete_instance_profile(InstanceProfileName=name))
    ctx.on_cleanup(_drop_profile)
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)
    return {"name": name, "arn": profile["Arn"]}


def _terminate_and_wait(ec2, instance_id, timeout_s=600):
    """Terminate and wait until the instance is `terminated`, so the network and the instance
    profile it references can then be deleted."""
    try:
        _call_with_retry(lambda: ec2.terminate_instances(InstanceIds=[instance_id]))
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "InvalidInstanceID.NotFound":
            raise RuntimeError(f"terminate {instance_id}: {exc}") from exc
        return
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        states = [
            i["State"]["Name"]
            for r in ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
            for i in r["Instances"]
        ]
        if all(s == "terminated" for s in states):
            return
        time.sleep(2)
    raise RuntimeError(f"{instance_id} did not reach terminated within {timeout_s}s")


def _launch_fleet(ctx, roles, *, without_profile=()):
    """Mint the estate: a network, an SSM instance profile, and one instance per role.

    `roles` names keys of _AMI_PARAMS. A role in `without_profile` boots with NO instance profile,
    so its agent cannot register. Returns {"tok", "ids": {role: instance-id}, "ami": {role: ami},
    "profile", "net"}.
    """
    ec2, ssm, iam = ctx.client("ec2"), ctx.client("ssm"), ctx.client("iam")
    tok = ctx.unique_name("sim2real-w22n-")
    types = sorted({_LINUX_TYPE if r.startswith("amazon-linux") else _WINDOWS_TYPE for r in roles})
    az = _usable_az(ec2, types)
    amis = {}
    for role in roles:
        ami = ssm.get_parameter(Name=_AMI_PARAMS[role])["Parameter"]["Value"]
        image = ec2.describe_images(ImageIds=[ami])["Images"][0]
        want = None if role.startswith("amazon-linux") else "windows"
        assert image.get("Platform") == want, (
            f"{_AMI_PARAMS[role]} must resolve to a {want or 'Linux'} image; {ami} reports "
            f"Platform={image.get('Platform')!r} Name={image.get('Name')!r}"
        )
        amis[role] = ami
    net = _public_network(ctx, ec2, az, tok)
    profile = _ssm_instance_profile(ctx, iam, tok)
    ids = {}
    for role in roles:
        kwargs = dict(
            ImageId=amis[role],
            InstanceType=_LINUX_TYPE if role.startswith("amazon-linux") else _WINDOWS_TYPE,
            MinCount=1, MaxCount=1,
            SubnetId=net["subnet_id"], SecurityGroupIds=[net["group_id"]],
            TagSpecifications=_tag_spec(ctx, tok, ("instance", "volume"), role=role),
        )
        if role not in without_profile:
            kwargs["IamInstanceProfile"] = {"Name": profile["name"]}
        reservation = _call_with_retry(
            lambda kw=kwargs: ec2.run_instances(**kw),
            # A brand-new instance profile is not immediately resolvable by RunInstances.
            codes=_THROTTLE + ("InvalidParameterValue",), retries=75, delay=2.0,
        )
        iid = reservation["Instances"][0]["InstanceId"]
        ctx.on_cleanup(lambda i=iid: _terminate_and_wait(ec2, i))
        ids[role] = iid
    return {"tok": tok, "ids": ids, "ami": amis, "profile": profile, "net": net}


def _node_infos(ssm, instance_ids):
    """{instance-id: InstanceInformation} for the given ids, server-side filtered and paginated."""
    out = {}
    for page in ssm.get_paginator("describe_instance_information").paginate(
        Filters=[{"Key": "InstanceIds", "Values": list(instance_ids)}]
    ):
        for info in page["InstanceInformationList"]:
            out[info["InstanceId"]] = info
    return out


def _wait_registered(ssm, instance_ids, what="the fleet", *, ctx):
    """Poll until every id is a managed node with PingStatus Online. Never slept for."""
    want = set(instance_ids)
    infos = _poll(
        lambda: _node_infos(ssm, want),
        lambda got: set(got) == want and all(i.get("PingStatus") == "Online"
                                             for i in got.values()),
        timeout_s=_REGISTER_DEADLINE_S, interval_s=2.0,
        what=f"{what} ({sorted(want)}) registering as Online managed nodes", ctx=ctx,
    )
    return infos


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
