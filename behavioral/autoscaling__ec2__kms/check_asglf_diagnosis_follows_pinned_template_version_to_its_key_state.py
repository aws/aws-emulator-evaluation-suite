"""asglf-diagnosis-follows-pinned-template-version-to-its-key-state."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asglf-diagnosis-follows-pinned-template-version-to-its-key-state"
GROUP = "derivation"
SERVICES = ["autoscaling", "ec2", "kms"]


@tags("axis:happy-path", "concern:representation", "concern:e2e", "plane:control")
def run(ctx) -> None:
    """A group's launch template version literal resolves to that VERSION's own encrypted block
    device and KmsKeyId, not the template's newest version: a group pinned to version 1 derives
    the disabled key, while a group on $Latest over the same template derives version 2's key."""
    kms = ctx.client("kms")
    ec2 = ctx.client("ec2")
    subnet = _network(ctx, "10.84.0.0/16")
    bad = _key(ctx, "v1")
    good = _key(ctx, "v2")
    kms.disable_key(KeyId=bad["KeyId"])
    lt = _launch_template(ctx, _template_data(ctx, bad["Arn"]))
    v2 = ec2.create_launch_template_version(
        LaunchTemplateId=lt["LaunchTemplateId"], SourceVersion="1",
        LaunchTemplateData={"BlockDeviceMappings": [{"DeviceName": "/dev/xvda", "Ebs": {
            "VolumeSize": 8, "VolumeType": "gp3", "Encrypted": True, "KmsKeyId": good["Arn"],
            "DeleteOnTermination": True}}]})["LaunchTemplateVersion"]
    assert (v2["VersionNumber"], v2["DefaultVersion"]) == (2, False), (
        f"the second version should be number 2 and not default: {v2!r}")
    pinned = _group_create(ctx, {"LaunchTemplateName": lt["LaunchTemplateName"], "Version": "1"},
                           subnet)
    latest = _group_create(ctx, {"LaunchTemplateName": lt["LaunchTemplateName"],
                                 "Version": "$Latest"}, subnet)

    got_pinned = _diagnose(ctx, pinned)
    want_pinned = {"bounds": (0, 0, 1), "template": (lt["LaunchTemplateName"], "1"),
                   "key_ref": bad["Arn"], "key": (bad["KeyId"], "Disabled")}
    assert got_pinned == want_pinned, (
        f"the pinned group derived {got_pinned!r}, expected {want_pinned!r}")
    got_latest = _diagnose(ctx, latest)
    want_latest = {"bounds": (0, 0, 1), "template": (lt["LaunchTemplateName"], "$Latest"),
                   "key_ref": good["Arn"], "key": (good["KeyId"], "Enabled")}
    assert got_latest == want_latest, (
        f"the $Latest group derived {got_latest!r}, expected {want_latest!r}")


def _diagnose(ctx, name: str) -> dict:
    """Group bounds, its template reference, that version's KMS key reference, and the key's
    state -- four independent reads, in order."""
    g = _group(ctx, name)
    ref = g["LaunchTemplate"]
    vers = ctx.client("ec2").describe_launch_template_versions(
        LaunchTemplateName=ref["LaunchTemplateName"], Versions=[ref["Version"]])[
        "LaunchTemplateVersions"]
    assert len(vers) == 1, f"version {ref['Version']!r} resolved to {len(vers)} versions"
    refs = [b["Ebs"]["KmsKeyId"] for b in vers[0]["LaunchTemplateData"]["BlockDeviceMappings"]
            if b.get("Ebs", {}).get("KmsKeyId")]
    assert len(refs) == 1, f"expected one KMS-encrypted block device, got {refs!r}"
    meta = ctx.client("kms").describe_key(KeyId=refs[0])["KeyMetadata"]
    return {"bounds": (g["MinSize"], g["DesiredCapacity"], g["MaxSize"]),
            "template": (ref["LaunchTemplateName"], ref["Version"]),
            "key_ref": refs[0], "key": (meta["KeyId"], meta["KeyState"])}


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
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` codes mean
    the resource is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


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
            if "not found" not in str(exc).lower():
                raise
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
