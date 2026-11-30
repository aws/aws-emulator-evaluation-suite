"""ec2mr-dvpc-run-instances-rejects-security-group-from-another-vpc."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ec2mr-dvpc-run-instances-rejects-security-group-from-another-vpc"
GROUP = "default-vpc-membership-rejection"
SERVICES = ["ec2"]

#: A launch plus its termination wait. Above 300, so the suite's re-validation ceiling lifts to
#: 1800 s — the only supported mechanism; an env-var gate is deleted and lints as `env-gated-skip`.
_LAUNCH_DEADLINE_S = 600


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """RunInstances requires EVERY named security group, not just one, to share the subnet's VPC:
    a lone foreign group is rejected, and so is a list mixing a matching group with a foreign one,
    leaving no instance behind; the identical call with only matching groups succeeds.
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-ec2mr-")

    # The foreign group is the run's shared network's default group: a VPC other than the one
    # created below, present on every target, and never changed by this check.
    other_vpc = ctx.network().vpc_id
    foreign_sg = ctx.network().security_group_id

    vpc = ec2.create_vpc(CidrBlock="10.186.0.0/16",
                         TagSpecifications=_tags("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _drop_vpc(ctx, vpc))
    _poll_until(lambda: ec2.describe_vpcs(VpcIds=[vpc])["Vpcs"][0]["State"],
                lambda s: s == "available", description=f"vpc {vpc} available")
    az = _usable_az(ec2)
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.186.1.0/24", AvailabilityZone=az,
                              TagSpecifications=_tags("subnet", name))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _drop_subnet(ctx, subnet))
    own_sg = ec2.create_security_group(
        GroupName=name + "-sg", Description="sim2real ec2-multiregion vpc-membership control",
        VpcId=vpc, TagSpecifications=_tags("security-group", name))["GroupId"]
    ctx.on_cleanup(lambda: _drop_sg(ctx, own_sg))

    ami = _al2023_ami(ctx)
    before = _instances_in(ec2, vpc)
    assert before == set(), f"VPC {vpc!r} already holds instances {sorted(before)!r} before the launch"

    # --- break exactly one thing: the security group belongs to the OTHER VPC ------------------ #
    got = _error(lambda: ec2.run_instances(
        ImageId=ami, InstanceType="t3.micro", MinCount=1, MaxCount=1, SubnetId=subnet,
        SecurityGroupIds=[foreign_sg], TagSpecifications=_tags("instance", name + "-must-fail")))
    assert got == ("InvalidParameter", f"Security group {foreign_sg} and subnet {subnet} "
                   f"belong to different networks."), (
        f"RunInstances with security group {foreign_sg!r} (in {other_vpc!r}) and subnet {subnet!r} "
        f"(in {vpc!r}) returned {got!r}"
    )

    # --- the effect is ABSENT: no instance exists in either VPC ------------------------------- #
    assert _instances_in(ec2, vpc) == set(), (
        f"VPC {vpc!r} holds instances {sorted(_instances_in(ec2, vpc))!r} after a REJECTED launch"
    )

    # --- a list mixing a MATCHING group with the foreign one is refused too: one bad member is --- #
    got = _error(lambda: ec2.run_instances(
        ImageId=ami, InstanceType="t3.micro", MinCount=1, MaxCount=1, SubnetId=subnet,
        SecurityGroupIds=[own_sg, foreign_sg],
        TagSpecifications=_tags("instance", name + "-must-fail-2")))
    assert got == ("InvalidParameter", f"Security group {foreign_sg} and subnet {subnet} "
                   f"belong to different networks."), (
        f"RunInstances with security groups [{own_sg!r}, {foreign_sg!r}] (one matching {vpc!r}, one "
        f"from {other_vpc!r}) and subnet {subnet!r} returned {got!r}, expected the SAME refusal as "
        f"the foreign group alone — a matching group on the list must not excuse the foreign one"
    )
    assert _instances_in(ec2, vpc) == set(), (
        f"VPC {vpc!r} holds instances {sorted(_instances_in(ec2, vpc))!r} after a REJECTED mixed-group "
        f"launch"
    )

    # --- the positive control: the same launch with the MATCHING group succeeds ---------------- #
    inst = ec2.run_instances(
        ImageId=ami, InstanceType="t3.micro", MinCount=1, MaxCount=1, SubnetId=subnet,
        SecurityGroupIds=[own_sg], TagSpecifications=_tags("instance", name))["Instances"][0]
    inst_id = inst["InstanceId"]
    ctx.on_cleanup(lambda: _drop_instance(ctx, inst_id))
    assert inst["VpcId"] == vpc, (
        f"the launched instance {inst_id!r} reports VpcId={inst['VpcId']!r}, expected {vpc!r} — the "
        f"single-valued membership the derivation reads"
    )
    assert inst_id in _poll_until(
        lambda: _instances_in(ec2, vpc), lambda s: inst_id in s,
        timeout_s=float(_LAUNCH_DEADLINE_S), interval_s=5.0,
        description=f"instance {inst_id} listed under {vpc}"), (
        f"instance {inst_id!r} never appeared under the vpc-id filter for {vpc!r}"
    )
    assert inst_id not in _instances_in(ec2, other_vpc), (
        f"instance {inst_id!r} is also listed under the other VPC {other_vpc!r} — its membership "
        f"is not single-valued, so the derivation's set difference is undefined for it"
    )


def _poll_until(probe, predicate, *, timeout_s=120.0, interval_s=2.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _error(fn) -> tuple[str, str]:
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _tags(kind: str, name: str) -> list[dict]:
    return [{"ResourceType": kind,
             "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": "ec2-multiregion"}]}]


def _al2023_ami(ctx) -> str:
    """The region's current AL2023 x86_64 AMI. AMI ids are per-region and rotate, so never a literal."""
    ami = ctx.client("ssm").get_parameter(
        Name="/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
    )["Parameter"]["Value"]
    assert ami.startswith("ami-"), f"the SSM AMI alias resolved to {ami!r}, expected an ami-* id"
    return ami


def _usable_az(ec2, instance_type: str = "t3.micro") -> str:
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [instance_type]}])["InstanceTypeOfferings"]}
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert usable, (
        f"no available AZ in {ec2.meta.region_name!r} offers {instance_type!r}; offerings were "
        f"{sorted(offered)!r}"
    )
    return usable[0]


def _instances_in(ec2, vpc: str) -> set[str]:
    """Non-terminated instance ids in one VPC, paginated, filtered on instance-state-name."""
    assert ec2.can_paginate("describe_instances"), "describe_instances reports no paginator"
    return {i["InstanceId"] for page in ec2.get_paginator("describe_instances").paginate(
        Filters=[{"Name": "vpc-id", "Values": [vpc]},
                 {"Name": "instance-state-name",
                  "Values": ["pending", "running", "stopping", "stopped"]}])
        for res in page["Reservations"] for i in res["Instances"]}


def _state(ec2, inst: str) -> str:
    """The instance's state, or "not-yet-visible" while the id is still propagating.

    RunInstances returns an id that DescribeInstances does not resolve yet: measured against real AWS,
    `InvalidInstanceID.NotFound` one call after a successful launch. Letting that propagate would abort
    the poll below with an ERROR that reads exactly like a fidelity gap, so it is folded into a state
    the predicate simply has not reached. A genuinely absent instance therefore never satisfies the
    poll and the check still fails loudly, on the deadline, naming this value.
    """
    try:
        r = ec2.describe_instances(InstanceIds=[inst])["Reservations"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return "not-yet-visible"
        raise
    assert r and r[0]["Instances"], f"describe_instances({inst!r}) returned no instance"
    return r[0]["Instances"][0]["State"]["Name"]


def _drop_instance(ctx, inst: str) -> None:
    """Terminate and WAIT: a live ENI makes the subnet delete below raise DependencyViolation."""
    ec2 = ctx.client("ec2")
    try:
        ec2.terminate_instances(InstanceIds=[inst])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return
        raise
    _poll_until(lambda: _state(ec2, inst), lambda s: s == "terminated",
                timeout_s=600.0, interval_s=10.0, description=f"instance {inst} terminated")


def _drop_sg(ctx, sg: str) -> None:
    ec2 = ctx.client("ec2")
    _poll_until(lambda: _sg_deleted(ec2, sg), lambda ok: ok,
                timeout_s=300.0, interval_s=10.0, description=f"security group {sg} deleted")


def _sg_deleted(ec2, sg: str) -> bool:
    """One delete attempt. DependencyViolation means an ENI has not released yet: keep polling."""
    try:
        ec2.delete_security_group(GroupId=sg)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "InvalidGroup.NotFound":
            return True
        if code == "DependencyViolation":
            return False
        raise
    return True


def _drop_subnet(ctx, subnet: str) -> None:
    try:
        ctx.client("ec2").delete_subnet(SubnetId=subnet)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidSubnetID.NotFound":
            raise


def _drop_vpc(ctx, vpc: str) -> None:
    try:
        ctx.client("ec2").delete_vpc(VpcId=vpc)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidVpcID.NotFound":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
