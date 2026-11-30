"""cfn-scaling-policy-ref-and-arn-attribute-are-the-policy-arn."""

from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-scaling-policy-ref-and-arn-attribute-are-the-policy-arn"
GROUP = "deploy"
SERVICES = ['autoscaling', 'cloudformation', 'ec2']


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Ref and Fn::GetAtt Arn of an AWS::AutoScaling::ScalingPolicy both resolve to the policy's
    scalingPolicy ARN, the value alarm actions are wired with.
    """
    zones = _zones(ctx, 2)
    vpc = _vpc(ctx, "10.91.0.0/16")
    sub_a = _subnet(ctx, vpc, "10.91.1.0/24", zones[0])
    sub_b = _subnet(ctx, vpc, "10.91.2.0/24", zones[1])
    asg_name = ctx.unique_name("sim2real-asgbb-")
    template = {
        "Resources": {
            "Template": {"Type": "AWS::EC2::LaunchTemplate", "Properties": {
                "LaunchTemplateData": {"ImageId": _AL2023, "InstanceType": "t3.micro"}}},
            "Group": {"Type": "AWS::AutoScaling::AutoScalingGroup", "Properties": {
                "AutoScalingGroupName": asg_name, "MinSize": "0", "MaxSize": "1",
                "LaunchTemplate": {"LaunchTemplateId": {"Ref": "Template"},
                                   "Version": {"Fn::GetAtt": ["Template", "LatestVersionNumber"]}},
                "VPCZoneIdentifier": [sub_a, sub_b]}},
            "Policy": {"Type": "AWS::AutoScaling::ScalingPolicy", "Properties": {
                "AutoScalingGroupName": {"Ref": "Group"}, "AdjustmentType": "ChangeInCapacity",
                "ScalingAdjustment": 1}},
        },
        "Outputs": {"PolicyRef": {"Value": {"Ref": "Policy"}},
                    "PolicyArn": {"Value": {"Fn::GetAtt": ["Policy", "Arn"]}}},
    }
    ctx.on_cleanup(lambda: _poll(lambda: _asg_gone(ctx, asg_name), bool, timeout_s=600.0,
                                 interval_s=10.0, description=f"group {asg_name} gone"))
    stack = _create_stack(ctx, template)
    status = _stack_status(ctx, stack)
    assert status["StackStatus"] == "CREATE_COMPLETE", (
        f"stack ended {status['StackStatus']}: {_stack_failures(ctx, stack)!r}")
    outputs = {o["OutputKey"]: o["OutputValue"] for o in status.get("Outputs", [])}
    region = ctx.client("autoscaling").meta.region_name
    pattern = (rf"^arn:aws:autoscaling:{region}:\d{{12}}:scalingPolicy:[0-9a-f-]{{36}}:"
               rf"autoScalingGroupName/{re.escape(asg_name)}:policyName/.+$")
    assert re.match(pattern, outputs.get("PolicyRef", "")), (
        f"Ref of the scaling policy must be its scalingPolicy ARN, got {outputs.get('PolicyRef')!r}")
    assert outputs.get("PolicyArn") == outputs["PolicyRef"], (
        f"Fn::GetAtt Arn {outputs.get('PolicyArn')!r} differs from Ref {outputs['PolicyRef']!r}")


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=2.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return the final result (raises on timeout)."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _tags(ctx) -> list[dict]:
    return [{"Key": "sim2real", "Value": CHECK},
            {"Key": "Name", "Value": ctx.unique_name("sim2real-asgbb-")}]


def _spec(ctx, rtype: str) -> list[dict]:
    return [{"ResourceType": rtype, "Tags": _tags(ctx)}]


_ALREADY_GONE = {"InvalidGroup.NotFound", "InvalidSubnetID.NotFound", "InvalidVpcID.NotFound",
                 "InvalidLaunchTemplateName.NotFoundException", "InvalidLaunchTemplateId.NotFound",
                 "InvalidPlacementGroup.Unknown", "TargetGroupNotFound", "LoadBalancerNotFound"}


def _quiet(fn) -> None:
    """Run one teardown step; only the resource's own not-found codes mean it is already gone."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in _ALREADY_GONE:
            raise


def _zones(ctx, count: int) -> list[str]:
    zones = ctx.client("ec2").describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}],
    )["AvailabilityZones"]
    names = sorted(z["ZoneName"] for z in zones)
    assert len(names) >= count, f"the region offers {len(names)} zones, {count} are needed"
    return names[:count]


def _vpc(ctx, cidr: str) -> str:
    """A tagged VPC whose delete is registered before anything placed in it."""
    ec2 = ctx.client("ec2")
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=_spec(ctx, "vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _quiet(lambda: ec2.delete_vpc(VpcId=vpc)))
    return vpc


def _subnet(ctx, vpc: str, cidr: str, az: str) -> str:
    ec2 = ctx.client("ec2")
    sub = ec2.create_subnet(VpcId=vpc, CidrBlock=cidr, AvailabilityZone=az,
                            TagSpecifications=_spec(ctx, "subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _quiet(lambda: ec2.delete_subnet(SubnetId=sub)))
    return sub


_AL2023 = "resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_LIVE_STATES = ["pending", "running", "stopping", "stopped", "shutting-down"]


def _asg_gone(ctx, name: str) -> bool:
    asg = ctx.client("autoscaling")
    if asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]:
        return False
    live = ctx.client("ec2").describe_instances(Filters=[
        {"Name": "tag:aws:autoscaling:groupName", "Values": [name]},
        {"Name": "instance-state-name", "Values": _LIVE_STATES}])["Reservations"]
    return not live


_STACK_TERMINAL = {"CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
                   "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED",
                   "DELETE_COMPLETE", "DELETE_FAILED"}


def _stack_status(ctx, stack: str) -> dict:
    return ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"][0]


def _stack_settled(ctx, stack: str) -> dict:
    return _poll(lambda: _stack_status(ctx, stack),
                 lambda s: s["StackStatus"] in _STACK_TERMINAL,
                 timeout_s=900.0, interval_s=10.0, description=f"stack {stack} settles")


def _stack_failures(ctx, stack: str) -> list:
    events = ctx.client("cloudformation").describe_stack_events(StackName=stack)["StackEvents"]
    return [(e["LogicalResourceId"], e.get("ResourceStatusReason"))
            for e in events if e["ResourceStatus"].endswith("FAILED")]


def _delete_stack(ctx, stack: str) -> None:
    cfn = ctx.client("cloudformation")
    cfn.delete_stack(StackName=stack)
    stack_id = _stack_status(ctx, stack)["StackId"]
    _poll(lambda: cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"],
          lambda s: s in ("DELETE_COMPLETE", "DELETE_FAILED"),
          timeout_s=900.0, interval_s=10.0, description=f"stack {stack} deleted")
    final = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    assert final == "DELETE_COMPLETE", f"stack {stack} ended {final}"


def _create_stack(ctx, template: dict) -> str:
    """CreateStack with its delete registered first; returns the stack name once settled."""
    import json

    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-asgbb-stk-")
    cfn.create_stack(StackName=stack, TemplateBody=json.dumps(template),
                     Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: _delete_stack(ctx, stack))
    _stack_settled(ctx, stack)
    return stack


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
