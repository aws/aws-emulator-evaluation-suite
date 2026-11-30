"""asglf-zero-desired-group-records-no-launch-attempt-negative-delivery."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asglf-zero-desired-group-records-no-launch-attempt-negative-delivery"
GROUP = "environment-fidelity"
SERVICES = ["autoscaling", "ec2", "kms"]


@tags("axis:negative-delivery", "concern:negative-classes", "concern:e2e", "plane:control")
def run(ctx) -> None:
    """A group created at DesiredCapacity=0 never attempts a launch: it records no scaling activity
    and EC2 holds no instance carrying its group tag, while a sibling group over the SAME launch
    template, raised to 1, records a launch attempt within the same window.
    """
    kms = ctx.client("kms")
    subnet = _network(ctx, "10.81.0.0/16")
    key = _key(ctx, "zero")
    kms.disable_key(KeyId=key["KeyId"])
    lt = _launch_template(ctx, _template_data(ctx, key["Arn"]))
    spec = {"LaunchTemplateId": lt["LaunchTemplateId"], "Version": "1"}
    idle = _group_create(ctx, spec, subnet)
    control = _group_create(ctx, spec, subnet)

    g = _group(ctx, idle)
    assert (g["MinSize"], g["DesiredCapacity"], g["MaxSize"]) == (0, 0, 1), (
        f"the idle group must be 0/0/1 (min/desired/max), got "
        f"{(g['MinSize'], g['DesiredCapacity'], g['MaxSize'])!r}")

    # The differential barrier: the control group's launch attempt must reach a terminal activity
    # BEFORE the idle group's absence is read, so the absence covers a window in which a launch
    # demonstrably could have been recorded.
    ctx.client("autoscaling").set_desired_capacity(AutoScalingGroupName=control,
                                                   DesiredCapacity=1)
    ctx.on_cleanup(lambda: _drain(ctx, control))
    act = _first_terminal_activity(ctx, control)
    assert act["Description"].startswith("Launching a new EC2 instance"), (
        f"the control group's terminal activity is not a launch: {act['Description']!r}")
    tried = [i["InstanceId"] for i in _group_instances_ec2(ctx, control)]
    assert len(tried) >= 1, (
        f"EC2 holds no instance tagged with the control group's name after its launch attempt: "
        f"{tried!r}")

    acts = _activities(ctx, idle)
    assert acts == [], f"the desired=0 group recorded scaling activities: {acts!r}"
    assert _group(ctx, idle)["Instances"] == [], "the desired=0 group lists instances"
    seen = [(i["InstanceId"], i["State"]["Name"]) for i in _group_instances_ec2(ctx, idle)]
    assert seen == [], f"EC2 holds instances tagged with the desired=0 group: {seen!r}"


# ===== helpers =====
_AL2023_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_TERMINAL_ACTIVITY = ("Successful", "Cancelled", "Failed")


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


def _key(ctx, label: str) -> dict:
    """A fresh symmetric customer key; its 7-day scheduled deletion is registered first."""
    kms = ctx.client("kms")
    meta = kms.create_key(Description=ctx.unique_name(f"sim2real-asglf-{label}-"),
                          Tags=[{"TagKey": "sim2real", "TagValue": "asglf"}])["KeyMetadata"]
    ctx.on_cleanup(_teardown(lambda: kms.schedule_key_deletion(
        KeyId=meta["KeyId"], PendingWindowInDays=7), "NotFoundException"))
    return meta


def _teardown(undo, *not_found: str):
    """``undo()`` where a failed delete raises; only its own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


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


def _launch_template(ctx, data: dict) -> dict:
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-asglf-lt-")
    lt = ec2.create_launch_template(LaunchTemplateName=name, LaunchTemplateData=data)[
        "LaunchTemplate"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(
        LaunchTemplateId=lt["LaunchTemplateId"]), "InvalidLaunchTemplateId.NotFound"))
    return lt


def _group_create(ctx, lt_spec: dict, subnet: str, *, max_size: int = 1) -> str:
    """A 0/max/0 group; its force-delete (waiting until the group is gone) is registered first."""
    asg = ctx.client("autoscaling")
    name = ctx.unique_name("sim2real-asglf-asg-")

    def _delete() -> None:
        try:
            asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
        except ClientError as exc:
            error = exc.response["Error"]
            if error["Code"] != "ValidationError" or "not found" not in error.get(
                    "Message", "").lower():
                raise
            return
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


def _activities(ctx, name: str) -> list[dict]:
    return ctx.client("autoscaling").describe_scaling_activities(
        AutoScalingGroupName=name)["Activities"]


def _first_terminal_activity(ctx, name: str, *, timeout_s: float = 420.0) -> dict:
    """Poll until the group has an activity in a TERMINAL status code; return the newest one.

    PreInService/InProgress are transient and never asserted.
    """
    acts = _poll(lambda: [a for a in _activities(ctx, name)
                          if a["StatusCode"] in _TERMINAL_ACTIVITY],
                 bool, timeout_s=timeout_s, interval_s=8,
                 description=f"group {name} records a terminal scaling activity")
    return acts[0]


def _drain(ctx, name: str) -> None:
    """Min=Desired=0, then wait until the group lists no instance."""
    ctx.client("autoscaling").update_auto_scaling_group(
        AutoScalingGroupName=name, MinSize=0, DesiredCapacity=0)
    _poll(lambda: _group(ctx, name)["Instances"], lambda i: i == [], timeout_s=420,
          interval_s=10, description=f"group {name} drained")


def _group_instances_ec2(ctx, name: str) -> list[dict]:
    """Every instance EC2 attributes to the group by its launch tag, any state."""
    out: list[dict] = []
    for page in ctx.client("ec2").get_paginator("describe_instances").paginate(Filters=[
            {"Name": "tag:aws:autoscaling:groupName", "Values": [name]}]):
        out.extend(i for r in page["Reservations"] for i in r["Instances"])
    return out


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
