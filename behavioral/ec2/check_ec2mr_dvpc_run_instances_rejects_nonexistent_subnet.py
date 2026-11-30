"""ec2mr-dvpc-run-instances-rejects-nonexistent-subnet."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "ec2mr-dvpc-run-instances-rejects-nonexistent-subnet"
GROUP = "default-vpc-membership-rejection"
SERVICES = ["ec2"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A launch into a nonexistent subnet is rejected `InvalidSubnetID.NotFound`, with its exact
    message, never as an access failure that would make an absent resource look like a permissions
    problem.
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-ec2mr-")
    ami = _al2023_ami(ctx)

    # A syntactically valid but nonexistent subnet id: the reference boundary, not a validation one.
    absent = "subnet-00000000000000000"
    expected = ("InvalidSubnetID.NotFound", f"The subnet ID '{absent}' does not exist")
    described = _client_error(lambda: ec2.describe_subnets(SubnetIds=[absent]))
    assert described == expected, (
        f"describe_subnets for the absent id {absent!r} returned {described!r}, expected "
        f"{expected!r} — the precondition for the launch assertion below"
    )

    got = _client_error(lambda: ec2.run_instances(
        ImageId=ami, InstanceType="t3.micro", MinCount=1, MaxCount=1, SubnetId=absent,
        TagSpecifications=_tags("instance", name + "-must-fail")))
    assert got == expected, (
        f"RunInstances into the absent subnet {absent!r} returned {got!r}, expected {expected!r}. "
        f"An AuthFailure or UnauthorizedOperation here makes an absent resource indistinguishable "
        f"from an unreachable one"
    )

    # --- the effect is ABSENT: nothing was tagged into existence ------------------------------- #
    tagged = {i["InstanceId"] for page in ec2.get_paginator("describe_instances").paginate(
        Filters=[{"Name": "tag:Name", "Values": [name + "-must-fail"]}])
        for res in page["Reservations"] for i in res["Instances"]}
    assert tagged == set(), (
        f"the rejected launch left instances {sorted(tagged)!r} behind — a create that fails must "
        f"create nothing"
    )

    # --- the positive control: the identical launch into a REAL subnet succeeds ----------------- #
    net = ctx.network()
    az = _usable_az(ec2)
    assert az in net.subnets, f"the network has no subnet in {az!r}, which offers t3.micro"
    subnet_id = net.subnets[az]
    inst = ec2.run_instances(
        ImageId=ami, InstanceType="t3.micro", MinCount=1, MaxCount=1,
        SubnetId=subnet_id,
        TagSpecifications=_tags("instance", name))["Instances"][0]
    inst_id = inst["InstanceId"]
    ctx.on_cleanup(lambda: _drop_instance(ctx, inst_id))

    # --- an INDEPENDENT read, not the launch's own response, confirms the membership ------------- #
    seen = _poll_until(lambda: _describe(ec2, inst_id), lambda d: d is not None,
                        description=f"instance {inst_id} visible to describe_instances")
    assert seen["SubnetId"] == subnet_id, (
        f"describe_instances({inst_id!r}) reports SubnetId={seen['SubnetId']!r}, expected "
        f"{subnet_id!r}"
    )
    assert seen["VpcId"] == net.vpc_id, (
        f"describe_instances({inst_id!r}) reports VpcId={seen['VpcId']!r}, expected {net.vpc_id!r}"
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


def _client_error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises. Raises when the call SUCCEEDS: real AWS rejects it."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call succeeded; real AWS rejects it. Result: {result!r}")


def _tags(kind: str, name: str) -> list[dict]:
    return [{"ResourceType": kind,
             "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": "ec2-multiregion"}]}]


def _al2023_ami(ctx) -> str:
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


def _describe(ec2, inst: str) -> dict | None:
    """The instance dict, or None while RunInstances's id has not yet resolved in DescribeInstances."""
    from botocore.exceptions import ClientError

    try:
        r = ec2.describe_instances(InstanceIds=[inst])["Reservations"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return None
        raise
    assert r and r[0]["Instances"], f"describe_instances({inst!r}) returned no instance"
    return r[0]["Instances"][0]


def _state(ec2, inst: str) -> str:
    """The instance's state, or "not-yet-visible" while the id is still propagating."""
    described = _describe(ec2, inst)
    return "not-yet-visible" if described is None else described["State"]["Name"]


def _drop_instance(ctx, inst: str) -> None:
    from botocore.exceptions import ClientError

    ec2 = ctx.client("ec2")
    try:
        ec2.terminate_instances(InstanceIds=[inst])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return
        raise
    _poll_until(lambda: _state(ec2, inst), lambda s: s == "terminated",
                timeout_s=600.0, interval_s=10.0, description=f"instance {inst} terminated")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
