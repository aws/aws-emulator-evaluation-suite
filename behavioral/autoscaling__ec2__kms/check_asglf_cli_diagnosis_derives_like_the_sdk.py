"""asglf-cli-diagnosis-derives-like-the-sdk."""

from __future__ import annotations

import subprocess
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "asglf-cli-diagnosis-derives-like-the-sdk"
GROUP = "derivation"
SERVICES = ["autoscaling", "ec2", "kms"]


@tags("axis:happy-path", "concern:representation", "concern:e2e", "plane:control")
def run(ctx) -> None:
    """The aws CLI's own JMESPath filter projection and --output text rendering derive the same
    diagnosis as the SDK -- bounds, launch template reference, the referenced version's
    KmsKeyId, and that key's state -- where a shape wrong for the filter renders "None" here."""
    require_tools("aws")
    kms = ctx.client("kms")
    subnet = _network(ctx, "10.85.0.0/16")
    key = _key(ctx, "cli")
    kms.disable_key(KeyId=key["KeyId"])
    lt = _launch_template(ctx, _template_data(ctx, key["Arn"]))
    name = _group_create(ctx, {"LaunchTemplateId": lt["LaunchTemplateId"], "Version": "1"}, subnet)

    bounds = _aws(ctx, "autoscaling", "describe-auto-scaling-groups",
                  "--auto-scaling-group-names", name,
                  "--query", "AutoScalingGroups[0].[MinSize,DesiredCapacity,MaxSize]")
    assert bounds.split() == ["0", "0", "1"], f"CLI bounds rendered {bounds!r}"
    tmpl = _aws(ctx, "autoscaling", "describe-auto-scaling-groups",
                "--auto-scaling-group-names", name,
                "--query", "AutoScalingGroups[0].LaunchTemplate.[LaunchTemplateName,Version]")
    assert tmpl.split() == [lt["LaunchTemplateName"], "1"], f"CLI template rendered {tmpl!r}"
    ref = _aws(ctx, "ec2", "describe-launch-template-versions",
               "--launch-template-name", lt["LaunchTemplateName"], "--versions", "1",
               "--query", "LaunchTemplateVersions[0].LaunchTemplateData.BlockDeviceMappings"
                          "[?Ebs.KmsKeyId].Ebs.KmsKeyId | [0]")
    assert ref == key["Arn"], f"CLI key reference rendered {ref!r}, expected {key['Arn']!r}"
    state = _aws(ctx, "kms", "describe-key", "--key-id", ref,
                 "--query", "KeyMetadata.[KeyId,KeyState]")
    assert state.split() == [key["KeyId"], "Disabled"], f"CLI key state rendered {state!r}"

    sdk = _group(ctx, name)
    sdk_bounds = [str(sdk[k]) for k in ("MinSize", "DesiredCapacity", "MaxSize")]
    assert sdk_bounds == bounds.split(), f"the SDK reads {sdk_bounds!r}, the CLI {bounds!r}"


def _aws(ctx, *args: str) -> str:
    proc = subprocess.run(["aws", *args, "--region", ctx.region, "--output", "text"],
                          env=ctx.subprocess_env(), capture_output=True, text=True, timeout=120)
    assert proc.returncode == 0, f"aws {' '.join(args[:2])} exited {proc.returncode}: {proc.stderr!r}"
    return proc.stdout.strip()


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
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` codes mean gone."""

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
            if "not found" not in exc.response["Error"].get("Message", "").lower():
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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
