"""asglf-group-round-trips-bounds-template-reference-and-defaults."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asglf-group-round-trips-bounds-template-reference-and-defaults"
GROUP = "environment-fidelity"
SERVICES = ["autoscaling", "ec2", "kms"]


@tags("axis:happy-path", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A 0/1/0 group created from a launch template by ID only round-trips its bounds and version
    literal, resolves the template's name from EC2 and its zone from the subnet, applies the
    documented defaults, and leaves every unset property absent."""
    ec2 = ctx.client("ec2")
    subnet = _network(ctx, "10.86.0.0/16")
    zone = ec2.describe_subnets(SubnetIds=[subnet])["Subnets"][0]["AvailabilityZone"]
    key = _key(ctx, "rt")
    lt = _launch_template(ctx, _template_data(ctx, key["Arn"]))
    name = _group_create(ctx, {"LaunchTemplateId": lt["LaunchTemplateId"], "Version": "1"}, subnet)
    g = _group(ctx, name)

    declared = {k: g.get(k) for k in ("MinSize", "MaxSize", "DesiredCapacity",
                                       "VPCZoneIdentifier", "LaunchTemplate", "AvailabilityZones")}
    assert declared == {
        "MinSize": 0, "MaxSize": 1, "DesiredCapacity": 0, "VPCZoneIdentifier": subnet,
        "LaunchTemplate": {"LaunchTemplateId": lt["LaunchTemplateId"],
                           "LaunchTemplateName": lt["LaunchTemplateName"], "Version": "1"},
        "AvailabilityZones": [zone]}, f"declared/derived values did not round-trip: {declared!r}"
    defaults = {k: g.get(k) for k in ("HealthCheckType", "HealthCheckGracePeriod",
                                       "DefaultCooldown", "TerminationPolicies",
                                       "NewInstancesProtectedFromScaleIn", "LoadBalancerNames",
                                       "TargetGroupARNs", "SuspendedProcesses", "EnabledMetrics",
                                       "Instances")}
    assert defaults == {
        "HealthCheckType": "EC2", "HealthCheckGracePeriod": 0, "DefaultCooldown": 300,
        "TerminationPolicies": ["Default"], "NewInstancesProtectedFromScaleIn": False,
        "LoadBalancerNames": [], "TargetGroupARNs": [], "SuspendedProcesses": [],
        "EnabledMetrics": [], "Instances": []}, f"defaults were not applied: {defaults!r}"
    slr = g.get("ServiceLinkedRoleARN", "")
    assert slr == (f"arn:aws:iam::{ctx.account}:role/aws-service-role/"
                   f"autoscaling.amazonaws.com/AWSServiceRoleForAutoScaling"), (
        f"the group's service-linked role is {slr!r}")
    present = sorted(k for k in ("LaunchConfigurationName", "MixedInstancesPolicy",
                                 "PlacementGroup", "MaxInstanceLifetime", "WarmPoolConfiguration",
                                 "Context", "DesiredCapacityType") if k in g)
    assert present == [], f"properties never set came back present: {present!r}"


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
    """``undo()``, where only the resource's own ``not_found`` codes mean it is already gone."""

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
