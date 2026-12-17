"""in-service-instance-is-already-registered-in-the-group-target-group."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "in-service-instance-is-already-registered-in-the-group-target-group"
GROUP = "resource-binding"
SERVICES = ["autoscaling", "ec2", "elbv2"]

AMI_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
INSTANCE_TYPE = "t3.micro"


def _gone_ok(fn, *codes: str):
    def go() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return go


def _wait(read, done, what: str, budget_s: float):
    """Poll ``read`` until ``done`` holds; raise naming ``what`` and the last value on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f} s; last read {value!r}")
        time.sleep(2)


def _delete_with_backoff(fn, gone: str) -> None:
    """Delete once its dependents are released; a released ENI can lag the instance's end."""
    for attempt in range(8):
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == gone:
                return
            if code != "DependencyViolation" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 30))


def _members(asg, name: str) -> list:
    groups = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]
    return groups[0]["Instances"] if groups else []


def _registered(elbv2, tg_arn: str) -> dict:
    rows = elbv2.describe_target_health(TargetGroupArn=tg_arn)["TargetHealthDescriptions"]
    return {r["Target"]["Id"]: r["TargetHealth"] for r in rows}


def _retire_group(asg, name: str) -> None:
    if asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]:
        asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    _wait(lambda: asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"],
          lambda g: g == [], f"deletion of group {name}", 900)


@tags("axis:happy-path", "cap:c4", "concern:e2e", "plane:control")
def run(ctx) -> None:
    """An Auto Scaling instance reaches InService only once it is registered with the group's target
    group, which then lists it, and scale-in removes it from the target group before it terminates.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/ec2-auto-scaling-lifecycle.html
    """
    ec2 = ctx.client("ec2")
    asg = ctx.client("autoscaling")
    elbv2 = ctx.client("elbv2")
    name = ctx.unique_name("sim2real-xsvc-insvc-")
    labels = [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": CHECK}]

    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [INSTANCE_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {INSTANCE_TYPE!r}: offerings {sorted(offered)!r}"

    vpc_id = ec2.create_vpc(CidrBlock="10.74.0.0/16", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": labels}])["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _delete_with_backoff(lambda: ec2.delete_vpc(VpcId=vpc_id),
                                                "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.74.2.0/24", AvailabilityZone=zones[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": labels}])["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _delete_with_backoff(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                                                "InvalidSubnetID.NotFound"))

    template_id = ec2.create_launch_template(
        LaunchTemplateName=name,
        LaunchTemplateData={
            "ImageId": f"resolve:ssm:{AMI_PARAMETER}", "InstanceType": INSTANCE_TYPE,
            "MetadataOptions": {"HttpTokens": "required"},
            "TagSpecifications": [{"ResourceType": "instance", "Tags": labels},
                                  {"ResourceType": "volume", "Tags": labels}],
        },
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": labels}],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(_gone_ok(lambda: ec2.delete_launch_template(LaunchTemplateId=template_id),
                            "InvalidLaunchTemplateId.NotFound"))

    tg_arn = elbv2.create_target_group(
        Name=name[-32:].lstrip("-"), Protocol="HTTP", Port=80, VpcId=vpc_id, TargetType="instance",
        Tags=[{"Key": "sim2real", "Value": CHECK}])["TargetGroups"][0]["TargetGroupArn"]
    ctx.on_cleanup(_gone_ok(lambda: elbv2.delete_target_group(TargetGroupArn=tg_arn),
                            "TargetGroupNotFound"))
    elbv2.modify_target_group_attributes(TargetGroupArn=tg_arn, Attributes=[
        {"Key": "deregistration_delay.timeout_seconds", "Value": "0"}])

    asg.create_auto_scaling_group(
        AutoScalingGroupName=name, MinSize=1, MaxSize=1, DesiredCapacity=1,
        LaunchTemplate={"LaunchTemplateId": template_id, "Version": "$Default"},
        VPCZoneIdentifier=subnet_id, TargetGroupARNs=[tg_arn],
        Tags=[{"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": True}],
    )
    ctx.on_cleanup(lambda: _retire_group(asg, name))

    members = _wait(lambda: _members(asg, name),
                    lambda m: len(m) == 1 and m[0]["LifecycleState"] == "InService",
                    "the group's one instance reaching InService", 900)
    instance_id = members[0]["InstanceId"]
    # Read right after InService: registration finished before the instance entered service.
    targets = _registered(elbv2, tg_arn)
    assert set(targets) == {instance_id}, (
        f"an InService instance must already be the target group's one target; it lists {targets!r}")
    assert targets[instance_id].get("State") == "unused", (
        f"a target group no load balancer uses reports its target unused, got {targets!r}")
    assert targets[instance_id].get("Reason") == "Target.NotInUse", (
        f"the unused target must carry reason Target.NotInUse, got {targets!r}")
    reservations = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    instance = reservations[0]["Instances"][0]
    assert instance["State"]["Name"] == "running", f"the InService instance is {instance['State']!r}"
    assert {"Key": "aws:autoscaling:groupName", "Value": name} in instance.get("Tags", []), (
        f"the instance must carry its group's name tag, it has {instance.get('Tags')!r}")

    def state() -> str:
        return (ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]
                ["Instances"][0]["State"]["Name"])

    asg.update_auto_scaling_group(AutoScalingGroupName=name, MinSize=0, DesiredCapacity=0)
    # The instance state is read after the target group: a state short of terminated then shows
    # the target left the group before the instance terminated.
    left, after = _wait(lambda: (_registered(elbv2, tg_arn), state()),
                        lambda read: instance_id not in read[0],
                        "scale-in removing the instance from the target group", 600)
    assert left == {}, f"after scale-in to 0 the target group must be empty, it lists {left!r}"
    assert after != "terminated", (
        f"scale-in must deregister the target before the instance terminates; read {after!r}")
    _wait(state, lambda s: s == "terminated", "termination of the scaled-in instance", 600)
    _wait(lambda: _members(asg, name), lambda m: m == [], "the group dropping its member", 300)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
