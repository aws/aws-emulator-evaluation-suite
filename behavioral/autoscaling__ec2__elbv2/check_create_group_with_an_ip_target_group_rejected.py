"""create-group-with-an-ip-target-group-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-group-with-an-ip-target-group-rejected"
GROUP = "target-groups"
SERVICES = ["autoscaling", "ec2", "elbv2"]


def _refusal(fn):
    """``(code, message)`` of the error ``fn`` raises; an accepted call raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but returned {answer!r}")


def _until(what, read, *, budget_s):
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        last = read()
        if last:
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not seen within {budget_s:.0f}s; last read {last!r}")
        time.sleep(2)


def _groups(asg, name):
    return asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]


def _delete_group(asg, name):
    if not _groups(asg, name):
        return
    asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    _until("the group deleted", lambda: not _groups(asg, name), budget_s=300.0)


def _delete_target_group(elb, arn):
    try:
        elb.delete_target_group(TargetGroupArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "TargetGroupNotFound":
            raise


def _delete_template(ec2, template_id):
    try:
        ec2.delete_launch_template(LaunchTemplateId=template_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidLaunchTemplateId.NotFound":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A group registers instances, so CreateAutoScalingGroup refuses a target group of target type
    ip with ValidationError and creates no group, while the same request naming an instance target
    group in the same VPC creates one that lists it.
    """
    ec2 = ctx.client("ec2")
    asg = ctx.client("autoscaling")
    elb = ctx.client("elbv2")
    net = ctx.network()
    name = ctx.unique_name("sim2real-xsvc-asgip-")
    short = ctx.unique_name("sim2real-ip-")
    tagged = [{"Key": "sim2real", "Value": name}]

    images = ec2.describe_images(
        Owners=["amazon"],
        Filters=[{"Name": "name", "Values": ["al2023-ami-2023.*-kernel-*-x86_64"]},
                 {"Name": "state", "Values": ["available"]}],
    )["Images"]
    assert images, "no Amazon-owned AL2023 x86_64 image is listed in this region"
    template_id = ec2.create_launch_template(
        LaunchTemplateName=name,
        LaunchTemplateData={"ImageId": max(images, key=lambda i: i["CreationDate"])["ImageId"],
                            "InstanceType": "t3.micro"},
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": tagged}],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(lambda t=template_id: _delete_template(ec2, t))
    assert template_id.startswith("lt-"), f"launch template id has an unexpected form: {template_id!r}"

    arns = {}
    for kind in ("ip", "instance"):
        arn = elb.create_target_group(
            Name=f"{short}-{kind[:2]}", Protocol="HTTP", Port=80, VpcId=net.vpc_id,
            TargetType=kind, Tags=tagged,
        )["TargetGroups"][0]["TargetGroupArn"]
        ctx.on_cleanup(lambda a=arn: _delete_target_group(elb, a))
        assert f":{ctx.account}:targetgroup/{short}-{kind[:2]}/" in arn, (
            f"the {kind} target group ARN does not name it")
        arns[kind] = arn

    def create(target_group_arn):
        return asg.create_auto_scaling_group(
            AutoScalingGroupName=name,
            LaunchTemplate={"LaunchTemplateId": template_id, "Version": "$Latest"},
            MinSize=0, MaxSize=1, DesiredCapacity=0, VPCZoneIdentifier=net.subnet_ids[0],
            TargetGroupARNs=[target_group_arn],
            Tags=[{"Key": "sim2real", "Value": name, "PropagateAtLaunch": True,
                   "ResourceId": name, "ResourceType": "auto-scaling-group"}],
        )

    ctx.on_cleanup(lambda: _delete_group(asg, name))
    got = _refusal(lambda: create(arns["ip"]))
    message = (f"Provided Target Group '{arns['ip']}' has invalid target type. "
               f"Please ensure all provided Target Groups have target type of instance.")
    assert got == ("ValidationError", message), (
        f"a group naming an ip target group answered {got!r}")
    assert _groups(asg, name) == [], "the refused request left a group behind"

    create(arns["instance"])
    made = _until("the control group listed", lambda: _groups(asg, name), budget_s=60.0)
    assert made[0]["TargetGroupARNs"] == [arns["instance"]], (
        f"the control group lists {len(made[0]['TargetGroupARNs'])} target groups, not the instance one")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
