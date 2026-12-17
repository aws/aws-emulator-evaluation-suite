"""detach-of-eleven-target-groups-in-one-call-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "detach-of-eleven-target-groups-in-one-call-rejected"
GROUP = "limits"
SERVICES = ["autoscaling"]

_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_PER_CALL = 10


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _wait_for(read, done, *, budget_s: float, what: str):
    """Read until ``done(value)`` holds; raise naming ``what`` and the last value at the deadline."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _groups(asg, name: str) -> list:
    return asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]


def _delete_group(asg, name: str) -> None:
    """Force-delete the group and wait until it is gone, so its target groups are free."""
    if not _groups(asg, name):
        return
    asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    _wait_for(lambda: _groups(asg, name), lambda g: g == [], budget_s=600,
              what="deleting the Auto Scaling group")


def _states(asg, name: str) -> dict:
    """Target group ARN to attachment state, for every target group the group lists."""
    out, token = {}, None
    while True:
        kw = {"NextToken": token} if token else {}
        page = asg.describe_load_balancer_target_groups(AutoScalingGroupName=name, **kw)
        out.update({g["LoadBalancerTargetGroupARN"]: g["State"]
                    for g in page["LoadBalancerTargetGroups"]})
        token = page.get("NextToken")
        if not token:
            return out


def _attached(asg, name: str) -> set:
    """Target group ARNs the group still lists, in any state but Removed."""
    return {arn for arn, state in _states(asg, name).items() if state != "Removed"}


def _settled(states: dict, arns: list) -> bool:
    """Every ARN in ``arns`` has finished attaching."""
    return all(states.get(a) in ("Added", "InService") for a in arns)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DetachLoadBalancerTargetGroups takes at most 10 target groups per call: 11 in one request is
    refused and detaches none of them, while the same group detaches 10 and then the last one.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/APIReference/API_DetachLoadBalancerTargetGroups.html
    """
    asg = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    elbv2 = ctx.client("elbv2")
    ssm = ctx.client("ssm")
    label = [{"Key": "sim2real", "Value": CHECK}]

    vpc = ec2.create_vpc(CidrBlock="10.65.0.0/16",
                         TagSpecifications=[{"ResourceType": "vpc", "Tags": label}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    zone = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert zone, "the region lists no available zone"
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.65.1.0/24", AvailabilityZone=zone[0],
                               TagSpecifications=[{"ResourceType": "subnet", "Tags": label}],
                               )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound"))

    arns = []
    for i in range(_PER_CALL + 1):
        tg = elbv2.create_target_group(
            Name=ctx.unique_name(f"sim2real-dtg{i}-")[:32], Protocol="HTTP", Port=8080 + i,
            VpcId=vpc, TargetType="instance", Tags=label,
        )["TargetGroups"][0]["TargetGroupArn"]
        ctx.on_cleanup(_teardown(lambda a=tg: elbv2.delete_target_group(TargetGroupArn=a),
                                 "TargetGroupNotFound"))
        arns.append(tg)

    image = ssm.get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    template = ctx.unique_name("sim2real-dtg-lt-")
    ec2.create_launch_template(
        LaunchTemplateName=template, LaunchTemplateData={"ImageId": image, "InstanceType": "t3.micro"},
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": label}])
    ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(LaunchTemplateName=template),
                             "InvalidLaunchTemplateName.NotFoundException"))

    name = ctx.unique_name("sim2real-dtg-")
    asg.create_auto_scaling_group(
        AutoScalingGroupName=name, LaunchTemplate={"LaunchTemplateName": template},
        MinSize=0, MaxSize=1, DesiredCapacity=0, VPCZoneIdentifier=subnet,
        Tags=[{"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": True}])
    ctx.on_cleanup(lambda: _delete_group(asg, name))

    # Attachments still in progress count against the per-call limit, so the eleventh waits.
    asg.attach_load_balancer_target_groups(AutoScalingGroupName=name, TargetGroupARNs=arns[:_PER_CALL])
    _wait_for(lambda: _states(asg, name), lambda s: _settled(s, arns[:_PER_CALL]), budget_s=300,
              what="ten target groups finishing their attachment")
    asg.attach_load_balancer_target_groups(AutoScalingGroupName=name, TargetGroupARNs=arns[_PER_CALL:])
    _wait_for(lambda: _states(asg, name), lambda s: _settled(s, arns), budget_s=300,
              what="all 11 target groups finishing their attachment")

    code, msg = _refusal(lambda: asg.detach_load_balancer_target_groups(
        AutoScalingGroupName=name, TargetGroupARNs=arns))
    assert (code, msg) == ("ValidationError", (
        f"Trying to update too many Load Balancers/Target Groups at once. The limit is {_PER_CALL}")), (
        f"detaching 11 target groups in one call was answered {code!r}: {msg!r}")
    still = _attached(asg, name)
    assert still == set(arns), (
        f"the refused detach removed {len(set(arns) - still)} of 11 target groups")

    asg.detach_load_balancer_target_groups(AutoScalingGroupName=name, TargetGroupARNs=arns[:_PER_CALL])
    left = _wait_for(lambda: _attached(asg, name), lambda s: s == {arns[-1]}, budget_s=180,
                     what="ten target groups detaching in one call")
    assert left == {arns[-1]}, f"{len(left)} target groups remain after detaching ten, expected 1"

    asg.detach_load_balancer_target_groups(AutoScalingGroupName=name, TargetGroupARNs=[arns[-1]])
    _wait_for(lambda: _attached(asg, name), lambda s: s == set(), budget_s=180,
              what="the last target group detaching")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
