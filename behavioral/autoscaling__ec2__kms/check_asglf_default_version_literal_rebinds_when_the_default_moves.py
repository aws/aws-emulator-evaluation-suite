"""asglf-default-version-literal-rebinds-when-the-default-moves."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asglf-default-version-literal-rebinds-when-the-default-moves"
GROUP = "environment-fidelity"
SERVICES = ["autoscaling", "ec2", "kms"]


@tags("axis:happy-path", "concern:e2e", "plane:control", "cap:c4")
def run(ctx) -> None:
    """A group on Version "$Default" resolves it at LAUNCH: while the default is version 1 (root
    volume under a disabled key) the launch is Cancelled; after ModifyLaunchTemplate moves it to
    version 2 the same group launches an InService instance whose LaunchTemplate.Version is "2"."""
    kms = ctx.client("kms")
    ec2 = ctx.client("ec2")
    asg = ctx.client("autoscaling")
    subnet = _network(ctx, "10.87.0.0/16")
    key = _key(ctx, "def")
    kms.disable_key(KeyId=key["KeyId"])
    lt = _launch_template(ctx, _template_data(ctx, key["Arn"]))
    v2 = ec2.create_launch_template_version(
        LaunchTemplateId=lt["LaunchTemplateId"], SourceVersion="1",
        LaunchTemplateData={"BlockDeviceMappings": [{"DeviceName": "/dev/xvda", "Ebs": {
            "VolumeSize": 8, "VolumeType": "gp3", "DeleteOnTermination": True}}]})[
        "LaunchTemplateVersion"]
    ebs2 = v2["LaunchTemplateData"]["BlockDeviceMappings"][0]["Ebs"]
    assert "KmsKeyId" not in ebs2, f"version 2 must carry no customer key: {ebs2!r}"
    name = _group_create(ctx, {"LaunchTemplateId": lt["LaunchTemplateId"],
                               "Version": "$Default"}, subnet)
    ctx.on_cleanup(lambda: _drain(ctx, name))

    asg.set_desired_capacity(AutoScalingGroupName=name, DesiredCapacity=1)
    act = _first_terminal_activity(ctx, name)
    assert act["StatusCode"] == "Cancelled", (
        f"while $Default is version 1 the launch must end Cancelled, got {act['StatusCode']!r}")
    _drain(ctx, name)

    ec2.modify_launch_template(LaunchTemplateId=lt["LaunchTemplateId"], DefaultVersion="2")
    ref = _group(ctx, name)["LaunchTemplate"]["Version"]
    assert ref == "$Default", f"the group's version literal changed to {ref!r}"
    asg.set_desired_capacity(AutoScalingGroupName=name, DesiredCapacity=1)
    live = _poll(lambda: [i for i in _group(ctx, name)["Instances"]
                          if i["LifecycleState"] == "InService"], bool, timeout_s=420,
                 interval_s=10, description="the group launches once $Default is version 2")
    versions = [i["LaunchTemplate"]["Version"] for i in live]
    assert versions == ["2"], f"the launched instance records template versions {versions!r}"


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


def _schedule_key_deletion_checked(kms, **kwargs) -> None:
    """ScheduleKeyDeletion; its invalid-state refusal counts as done only for a key DescribeKey
    reads as pending deletion, and any other state, or a failed read, raises the refusal."""
    try:
        kms.schedule_key_deletion(**kwargs)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "KMSInvalidStateException":
            raise
        try:
            state = kms.describe_key(KeyId=kwargs["KeyId"])["KeyMetadata"]["KeyState"]
        except Exception:
            raise exc
        if state not in ("PendingDeletion", "PendingReplicaDeletion"):
            raise


def _key(ctx, label: str) -> dict:
    """A fresh symmetric customer key; its 7-day scheduled deletion is registered first."""
    kms = ctx.client("kms")
    meta = kms.create_key(Description=ctx.unique_name(f"sim2real-asglf-{label}-"),
                          Tags=[{"TagKey": "sim2real", "TagValue": "asglf"}])["KeyMetadata"]
    ctx.on_cleanup(lambda: _teardown_call(lambda: _schedule_key_deletion_checked(kms,
        KeyId=meta["KeyId"], PendingWindowInDays=7), gone=("NotFoundException",)))
    return meta


def _teardown_call(fn, *, gone: tuple) -> None:
    """Run one teardown call: a `gone` code (already deleted or pending deletion) is done,
    anything else raises."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in gone:
            raise


def _template_data(ctx, key_ref, *, encrypted=True, instance_type="t3.micro") -> dict:
    """Launch template data: one encrypted 8 GiB gp3 root volume under a customer key, instance
    tags."""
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
    ctx.on_cleanup(lambda: _teardown_call(lambda: ec2.delete_launch_template(
        LaunchTemplateId=lt["LaunchTemplateId"]), gone=("InvalidLaunchTemplateId.NotFound",)))
    return lt


def _group_create(ctx, lt_spec: dict, subnet: str, *, max_size: int = 1) -> str:
    """A 0/max/0 group; its force-delete (waiting until the group is gone) is registered first."""
    asg = ctx.client("autoscaling")
    name = ctx.unique_name("sim2real-asglf-asg-")

    def _delete() -> None:
        try:
            asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
        except ClientError as exc:
            if "not found" not in str(exc).lower():
                raise RuntimeError(f"group {name}: {exc}") from exc
        try:
            _poll(lambda: asg.describe_auto_scaling_groups(
                AutoScalingGroupNames=[name])["AutoScalingGroups"], lambda g: g == [],
                timeout_s=600, interval_s=10, description=f"group {name} deleted")
        except AssertionError as exc:
            raise RuntimeError(f"{exc}") from exc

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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
