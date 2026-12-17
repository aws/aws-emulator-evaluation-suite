"""group-naming-a-lambda-target-group-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "group-naming-a-lambda-target-group-rejected"
GROUP = "traffic-sources"
SERVICES = ["autoscaling", "elbv2"]

_AMI_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_TAGS = [{"Key": "sim2real", "Value": CHECK}]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call):
    """``(code, message)`` of the error ``call()`` raises; an unexpected success fails."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _groups(asg, name: str) -> list:
    return asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Auto Scaling refuses a Lambda-target group of Elastic Load Balancing as a traffic source, on
    create and on attach, and creates nothing; the same request with an instance target group works.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/attach-load-balancer-asg.html
    """
    asg, ec2, elb = ctx.client("autoscaling"), ctx.client("ec2"), ctx.client("elbv2")
    net = ctx.network()

    lambda_tg = elb.create_target_group(
        Name=ctx.unique_name("sim2real-fn-tg-"), TargetType="lambda", Tags=_TAGS,
    )["TargetGroups"][0]["TargetGroupArn"]
    ctx.on_cleanup(_teardown(lambda: elb.delete_target_group(TargetGroupArn=lambda_tg),
                             "TargetGroupNotFound"))
    instance_tg = elb.create_target_group(
        Name=ctx.unique_name("sim2real-in-tg-"), TargetType="instance", Protocol="HTTP", Port=80,
        VpcId=net.vpc_id, Tags=_TAGS,
    )["TargetGroups"][0]["TargetGroupArn"]
    ctx.on_cleanup(_teardown(lambda: elb.delete_target_group(TargetGroupArn=instance_tg),
                             "TargetGroupNotFound"))
    second_tg = elb.create_target_group(
        Name=ctx.unique_name("sim2real-in2-tg-"), TargetType="instance", Protocol="HTTP", Port=80,
        VpcId=net.vpc_id, Tags=_TAGS,
    )["TargetGroups"][0]["TargetGroupArn"]
    ctx.on_cleanup(_teardown(lambda: elb.delete_target_group(TargetGroupArn=second_tg),
                             "TargetGroupNotFound"))

    image = ctx.client("ssm").get_parameter(Name=_AMI_PARAMETER)["Parameter"]["Value"]
    template = ctx.unique_name("sim2real-fn-lt-")
    ec2.create_launch_template(
        LaunchTemplateName=template,
        LaunchTemplateData={"ImageId": image, "InstanceType": "t3.micro"},
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": _TAGS}],
    )
    ctx.on_cleanup(_teardown(
        lambda: ec2.delete_launch_template(LaunchTemplateName=template),
        "InvalidLaunchTemplateName.NotFoundException",
    ))

    group = ctx.unique_name("sim2real-fn-asg-")

    def _create(target_group: str):
        return asg.create_auto_scaling_group(
            AutoScalingGroupName=group,
            LaunchTemplate={"LaunchTemplateName": template, "Version": "$Latest"},
            MinSize=0, MaxSize=0, DesiredCapacity=0,
            VPCZoneIdentifier=net.subnet_ids[0],
            TrafficSources=[{"Identifier": target_group, "Type": "elbv2"}],
            Tags=[{**t, "PropagateAtLaunch": True} for t in _TAGS],
        )

    def _delete_group() -> None:
        try:
            asg.delete_auto_scaling_group(AutoScalingGroupName=group, ForceDelete=True)
        except ClientError:
            # Gone only when a read confirms it; any other refusal is a failed delete.
            if not _groups(asg, group):
                return
            raise
        deadline = time.monotonic() + 300
        while True:
            if not _groups(asg, group):
                return
            if time.monotonic() > deadline:
                raise AssertionError("the Auto Scaling group was still listed 300 s after delete")
            time.sleep(2)

    # Registered before the create, so a group a target wrongly accepts is still deleted.
    ctx.on_cleanup(_delete_group)

    prefix = "Provided Target Group '"
    suffix = ("' has invalid target type. Please ensure all provided Target Groups have target "
              "type of instance.")

    def _assert_target_type_refusal(got, surface: str) -> None:
        code, message = got
        assert code == "ValidationError", (
            f"{surface} with a Lambda target group gave code {code!r}, expected 'ValidationError'"
        )
        assert message.startswith(prefix) and message.endswith(suffix), (
            f"{surface} with a Lambda target group gave a message of {len(message)} characters "
            f"that does not read {prefix!r} <target group> {suffix!r}"
        )
        assert lambda_tg in message, (
            f"{surface}: the refusal does not name the Lambda target group it was handed"
        )

    _assert_target_type_refusal(_refusal(lambda: _create(lambda_tg)), "creating a group")
    assert _groups(asg, group) == [], "the refused create left an Auto Scaling group behind"

    _create(instance_tg)
    sources = asg.describe_traffic_sources(AutoScalingGroupName=group)["TrafficSources"]
    assert [(s["Identifier"], s["Type"]) for s in sources] == [(instance_tg, "elbv2")], (
        f"the group created with the instance target group lists {len(sources)} traffic "
        f"source(s) of types {[s.get('Type') for s in sources]!r}, expected that one group"
    )

    asg.attach_traffic_sources(
        AutoScalingGroupName=group,
        TrafficSources=[{"Identifier": second_tg, "Type": "elbv2"}],
    )
    attached = asg.describe_traffic_sources(AutoScalingGroupName=group)["TrafficSources"]
    assert sorted(s["Identifier"] for s in attached) == sorted([instance_tg, second_tg]), (
        f"after attaching a second instance target group the group lists {len(attached)} "
        "traffic source(s), expected both instance target groups"
    )

    _assert_target_type_refusal(_refusal(lambda: asg.attach_traffic_sources(
        AutoScalingGroupName=group,
        TrafficSources=[{"Identifier": lambda_tg, "Type": "elbv2"}],
    )), "attaching")
    after = asg.describe_traffic_sources(AutoScalingGroupName=group)["TrafficSources"]
    assert sorted(s["Identifier"] for s in after) == sorted([instance_tg, second_tg]), (
        f"after the refused attach the group lists {len(after)} traffic source(s), expected only "
        "the two instance target groups"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
