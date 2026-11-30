"""asglf-rebuilding-template-and-group-rejected-as-duplicates."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asglf-rebuilding-template-and-group-rejected-as-duplicates"
GROUP = "environment-fidelity"
SERVICES = ["autoscaling", "ec2", "kms"]


@tags("axis:rejection", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A second CreateLaunchTemplate replaying the first's ClientToken returns the same template
    unchanged, but a fresh token duplicates the name instead; a second CreateAutoScalingGroup
    under that name is AlreadyExists, except a bogus launch template reference validates first."""
    ec2 = ctx.client("ec2")
    asg = ctx.client("autoscaling")
    subnet = _network(ctx, "10.90.0.0/16")
    key = _key(ctx, "dup")
    data = _template_data(ctx, key["Arn"])
    token = ctx.unique_name("sim2real-asglf-tok-")
    lt = _launch_template(ctx, data, client_token=token)
    name = _group_create(ctx, {"LaunchTemplateId": lt["LaunchTemplateId"], "Version": "1"}, subnet)

    replay = ec2.create_launch_template(
        LaunchTemplateName=lt["LaunchTemplateName"], LaunchTemplateData=data,
        ClientToken=token)["LaunchTemplate"]
    assert (replay["LaunchTemplateId"], replay["LatestVersionNumber"]) == (
        lt["LaunchTemplateId"], 1), (
        f"replaying the create call's ClientToken built a different template: {replay!r}")

    code, message = _error_code(lambda: ec2.create_launch_template(
        LaunchTemplateName=lt["LaunchTemplateName"], LaunchTemplateData=data))
    assert code == "InvalidLaunchTemplateName.AlreadyExistsException", (
        f"a duplicate launch template name under a fresh token returned {code!r}")
    assert message == "Launch template name already in use.", (
        f"expected the exact conflicting-name message, got {message!r}")
    found = ec2.describe_launch_templates(LaunchTemplateNames=[lt["LaunchTemplateName"]])[
        "LaunchTemplates"]
    assert [(t["LaunchTemplateId"], t["LatestVersionNumber"]) for t in found] == [
        (lt["LaunchTemplateId"], 1)], f"the refused duplicate changed the template: {found!r}"

    code, message = _error_code(lambda: asg.create_auto_scaling_group(
        AutoScalingGroupName=name, MinSize=0, MaxSize=2, DesiredCapacity=0,
        LaunchTemplate={"LaunchTemplateId": lt["LaunchTemplateId"], "Version": "1"},
        VPCZoneIdentifier=subnet))
    assert code == "AlreadyExists", f"a duplicate group name returned {code!r}"
    assert message == (
        f"AutoScalingGroup by this name already exists - A group with the name {name} "
        f"already exists"), f"expected the exact duplicate-name message, got {message!r}"

    bogus_lt_id = "lt-00000000000000000"  # well-formed, but does not exist
    code, message = _error_code(lambda: asg.create_auto_scaling_group(
        AutoScalingGroupName=name, MinSize=0, MaxSize=2, DesiredCapacity=0,
        LaunchTemplate={"LaunchTemplateId": bogus_lt_id, "Version": "$Latest"},
        VPCZoneIdentifier=subnet))
    assert code == "ValidationError", (
        f"a duplicate group name over a nonexistent launch template returned {code!r} "
        "(expected the launch template validation, not the name validation, to win)")
    assert message == f"Malformed launch template Id: {bogus_lt_id}", (
        f"expected the exact malformed-template-id message, got {message!r}")

    g = _group(ctx, name)
    assert (g["MinSize"], g["DesiredCapacity"], g["MaxSize"]) == (0, 0, 1), (
        f"a refused duplicate changed the group's bounds: "
        f"{(g['MinSize'], g['DesiredCapacity'], g['MaxSize'])!r}")


# ===== helpers =====
_AL2023_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"


def _poll(probe, predicate, *, timeout_s, interval_s=5.0, description="condition"):
    """Bounded poll to an observable condition. RAISES on the deadline, never returns a miss."""
    deadline = time.monotonic() + timeout_s
    last = probe()
    while not predicate(last):
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not observed within {timeout_s}s; last {last!r}")
        time.sleep(interval_s)
        last = probe()
    return last


def _error_code(fn):
    """Call fn(); return its botocore error code and message. RAISES if the call succeeds: real
    AWS rejects it, so there is no error to read."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call succeeded; real AWS rejects it: {result!r}")


def _network(ctx, cidr: str) -> str:
    """A VPC with one private subnet in an AZ offering t3.micro; returns the subnet id.

    No internet gateway and no NAT: the launches under test fail before the guest boots, and the
    positive controls only need EC2 to report the instance running, not to reach anything.
    """
    ec2 = ctx.client("ec2")
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": ["t3.micro"]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available AZ in {ctx.region!r} offers t3.micro: {sorted(offered)!r}"
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=[{"ResourceType": "vpc", "Tags": [
        {"Key": "Name", "Value": ctx.unique_name("sim2real-asglf-")}]}])["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _retry_dependency(lambda: ec2.delete_vpc(VpcId=vpc)))
    sub = ec2.create_subnet(VpcId=vpc, CidrBlock=cidr.replace(".0.0/16", ".1.0/24"),
                            AvailabilityZone=zones[0])["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _retry_dependency(lambda: ec2.delete_subnet(SubnetId=sub)))
    return sub


def _retry_dependency(fn, timeout_s: float = 300.0) -> None:
    """Retry a delete refused with DependencyViolation (an instance ENI still releasing)."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DependencyViolation" or time.monotonic() > deadline:
                raise
        time.sleep(10)


def _teardown(undo, *not_found: str):
    """``undo()``, where only the resource's own ``not_found`` codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _key(ctx, label: str) -> dict:
    """A fresh symmetric customer key; its 7-day scheduled deletion is registered first."""
    kms = ctx.client("kms")
    meta = kms.create_key(Description=ctx.unique_name(f"sim2real-asglf-{label}-"),
                          Tags=[{"TagKey": "sim2real", "TagValue": "asglf"}])["KeyMetadata"]
    ctx.on_cleanup(_teardown(lambda: kms.schedule_key_deletion(
        KeyId=meta["KeyId"], PendingWindowInDays=7), "NotFoundException"))
    return meta


def _template_data(ctx, key_ref, *, encrypted=True, instance_type="t3.micro") -> dict:
    """Launch template data: one encrypted root volume under a customer key (8 GiB gp3) and
    instance tags."""
    ami = ctx.client("ssm").get_parameter(Name=_AL2023_PARAM)["Parameter"]["Value"]
    ebs = {"VolumeSize": 8, "VolumeType": "gp3", "DeleteOnTermination": True}
    if encrypted is not None:
        ebs["Encrypted"] = encrypted
    if key_ref is not None:
        ebs["KmsKeyId"] = key_ref
    return {"ImageId": ami, "InstanceType": instance_type,
            "BlockDeviceMappings": [{"DeviceName": "/dev/xvda", "Ebs": ebs}],
            "TagSpecifications": [{"ResourceType": "instance", "Tags": [
                {"Key": "sim2real", "Value": "asglf"}]}]}


def _launch_template(ctx, data: dict, *, client_token: str | None = None) -> dict:
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-asglf-lt-")
    kwargs = {"LaunchTemplateName": name, "LaunchTemplateData": data}
    if client_token is not None:
        kwargs["ClientToken"] = client_token
    lt = ec2.create_launch_template(**kwargs)["LaunchTemplate"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(
        LaunchTemplateId=lt["LaunchTemplateId"]), "InvalidLaunchTemplateId.NotFound"))
    return lt


def _group_create(ctx, lt_spec: dict, subnet: str, *, max_size: int = 1) -> str:
    """A 0/max/0 group; its force-delete (waiting until the group is gone) is registered first."""
    asg = ctx.client("autoscaling")
    name = ctx.unique_name("sim2real-asglf-asg-")

    def _delete() -> None:
        # DeleteAutoScalingGroup has no not-found error in its model; ForceDelete still has to
        # wait out a scaling activity already in progress, so that alone is retried.
        deadline = time.monotonic() + 60
        while True:
            try:
                asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
                break
            except ClientError as exc:
                if (exc.response["Error"]["Code"] != "ScalingActivityInProgressFault"
                        or time.monotonic() > deadline):
                    raise
                time.sleep(5)
        _poll(lambda: asg.describe_auto_scaling_groups(
            AutoScalingGroupNames=[name])["AutoScalingGroups"], lambda g: g == [],
            timeout_s=600, interval_s=10, description=f"group {name} deleted")

    ctx.on_cleanup(_delete)
    asg.create_auto_scaling_group(AutoScalingGroupName=name, MinSize=0, MaxSize=max_size,
                                  DesiredCapacity=0, LaunchTemplate=lt_spec,
                                  VPCZoneIdentifier=subnet)
    return name


def _group(ctx, name: str) -> dict:
    groups = ctx.client("autoscaling").describe_auto_scaling_groups(
        AutoScalingGroupNames=[name])["AutoScalingGroups"]
    assert len(groups) == 1, f"DescribeAutoScalingGroups({name!r}) returned {groups!r}"
    return groups[0]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
