"""delete-security-group-attached-to-a-running-instance-rejected-dependency-violation."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "delete-security-group-attached-to-a-running-instance-rejected-dependency-violation"
GROUP = "environment-fidelity"
SERVICES = ["ec2", "ssm"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Deleting a security group a running instance is a member of is rejected DependencyViolation,
    leaving the group and the instance's membership unchanged; detaching the group with
    ModifyInstanceAttribute lifts the dependency and the identical delete then succeeds."""
    ec2 = ctx.client("ec2")
    net = ctx.network()
    az = _usable_az(ec2, "t3.micro", net.availability_zones)
    subnet = net.subnets[az]

    keep = _group(ctx, ec2, net.vpc_id, "keep", "the group the instance keeps")
    doomed = _group(ctx, ec2, net.vpc_id, "doomed", "the group whose delete is under test")
    spare = _group(ctx, ec2, net.vpc_id, "spare", "an unattached control group")

    iid = _launch(ctx, ec2, subnet, sorted([keep, doomed]))
    attached = sorted(g["GroupId"] for g in _instance(ec2, iid)["SecurityGroups"])
    assert attached == sorted([keep, doomed]), (
        f"setup must leave the instance in both groups; got {attached!r}"
    )

    # Break exactly one thing: delete a group that is still attached.
    code, message = _error(lambda: ec2.delete_security_group(GroupId=doomed))
    expected = f"resource {doomed} has a dependent object"
    assert (code, message) == ("DependencyViolation", expected), (
        f"deleting a group a running instance references is rejected DependencyViolation with "
        f"message {expected!r}; got {(code, message)!r}"
    )

    # The effect is ABSENT: the group is still describable and still attached.
    assert _has_group(ec2, doomed), (
        f"the rejected delete must leave the group {doomed!r} in place; describe_security_groups no "
        f"longer returns it"
    )
    still = sorted(g["GroupId"] for g in _instance(ec2, iid)["SecurityGroups"])
    assert still == sorted([keep, doomed]), (
        f"the rejected delete must not change the instance's membership either; got {still!r}"
    )

    # Positive control in the same file: an unattached group in the same VPC deletes cleanly, so the
    # rejection is about the dependency and not about the caller or the VPC.
    ec2.delete_security_group(GroupId=spare)
    assert not _has_group(ec2, spare), (
        f"the unattached control group {spare!r} must be gone after DeleteSecurityGroup"
    )

    # ...and closing the loop: remove the attachment and the SAME delete now succeeds, which proves
    # the group was deletable all along and only the reference suppressed it.
    ec2.modify_instance_attribute(InstanceId=iid, Groups=[keep])
    after = _poll(lambda: sorted(g["GroupId"] for g in _instance(ec2, iid)["SecurityGroups"]),
                  lambda got: got == [keep],
                  description=f"instance {iid} down to the one group {keep}")
    assert after == [keep], f"the instance should now be in one group; got {after!r}"
    ec2.delete_security_group(GroupId=doomed)
    assert not _has_group(ec2, doomed), (
        f"after detaching it, {doomed!r} must delete; describe_security_groups still returns it"
    )


def _error(fn) -> tuple[str, str]:
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the call succeeded; real AWS rejects it, got {result!r}")


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=3.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _usable_az(ec2, instance_type: str, zones: list[str]) -> str:
    """The first of the network's zones that offers `instance_type`."""
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [instance_type]}])["InstanceTypeOfferings"]}
    usable = [z for z in zones if z in offered]
    assert usable, f"no zone of {zones!r} offers {instance_type!r}; offerings were {sorted(offered)!r}"
    return usable[0]


def _group(ctx, ec2, vpc_id: str, kind: str, desc: str) -> str:
    gid = ec2.create_security_group(
        GroupName=ctx.unique_name(f"sim2real-scn-{kind}-"),
        Description=f"sim2real reference-architectures {desc}", VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": [{"Key": "sim2real", "Value": "reference-architectures"}]}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _drop_group(ctx, gid))
    return gid


def _drop_group(ctx, gid: str) -> None:
    """Deleting an already-deleted group is not a failure; anything else is."""
    from botocore.exceptions import ClientError

    try:
        ctx.client("ec2").delete_security_group(GroupId=gid)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidGroup.NotFound":
            raise


def _has_group(ec2, gid: str) -> bool:
    from botocore.exceptions import ClientError

    try:
        ec2.describe_security_groups(GroupIds=[gid])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidGroup.NotFound":
            return False
        raise
    return True


def _al2023_ami(ctx) -> str:
    p = ctx.client("ssm").get_parameter(
        Name="/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64")
    ami = p["Parameter"]["Value"]
    assert ami.startswith("ami-"), f"the SSM parameter should hold an AMI id, got {ami!r}"
    return ami


def _launch(ctx, ec2, subnet: str, groups: list[str]) -> str:
    iid = ec2.run_instances(
        ImageId=_al2023_ami(ctx), InstanceType="t3.micro", MinCount=1, MaxCount=1,
        SubnetId=subnet, SecurityGroupIds=groups, MetadataOptions={"HttpTokens": "required"},
        TagSpecifications=[{"ResourceType": "instance",
                            "Tags": [{"Key": "sim2real",
                                      "Value": "reference-architectures"}]}],
    )["Instances"][0]["InstanceId"]
    ctx.on_cleanup(lambda: _terminate(ctx, [iid]))
    ec2.get_waiter("instance_running").wait(InstanceIds=[iid], WaiterConfig={"Delay": 2, "MaxAttempts": 300})
    return iid


def _terminate(ctx, ids: list[str]) -> None:
    from botocore.exceptions import ClientError

    ec2 = ctx.client("ec2")
    try:
        ec2.terminate_instances(InstanceIds=ids)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
            raise
        return
    ec2.get_waiter("instance_terminated").wait(InstanceIds=ids, WaiterConfig={"Delay": 2, "MaxAttempts": 300})


def _instance(ec2, iid: str) -> dict:
    found = []
    for page in ec2.get_paginator("describe_instances").paginate(InstanceIds=[iid]):
        found.extend(i for r in page["Reservations"] for i in r["Instances"])
    assert len(found) == 1, f"describe_instances returned {len(found)} rows for {iid!r}"
    return found[0]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
