"""metrics-list-with-one-unknown-name-rejected-whole."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "metrics-list-with-one-unknown-name-rejected-whole"
GROUP = "metrics"
SERVICES = ["autoscaling"]

_AMI = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_PREFIX = "Valid metrics collection types are: ["
_BOGUS = "GroupQueuedRequests"


def _refused(call):
    """``(code, message, status)`` of the refusal ``call`` meets; an accepted call raises."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"], exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"the call was accepted where a refusal was expected: {answer!r}")


def _assert_refusal(got, what):
    """A ValidationError 400 whose exact message lists the valid metric names: the valid one
    sent is among them and the unknown one is not, in whatever order AWS lists them."""
    code, message, status = got
    names = message[len(_PREFIX):-2].split(", ") if message.startswith(_PREFIX) else []
    assert (code, message) == ("ValidationError", f"{_PREFIX}{', '.join(names)}]."), (
        f"{what} answered {code!r} {message!r}, expected ValidationError listing the valid names"
    )
    assert status == 400, f"{what} answered HTTP {status!r}, expected 400"
    assert "GroupMaxSize" in names, f"{what}: the valid name is missing from {message!r}"
    assert _BOGUS not in names, f"{what}: the unknown name is listed as valid in {message!r}"


def _quiet_delete(call, missing_word):
    """Run a delete; only an answer whose message says the thing is gone counts as done."""
    try:
        call()
    except ClientError as exc:
        err = exc.response["Error"]
        if missing_word not in err["Message"] and not err["Code"].endswith("NotFoundException"):
            raise


def _drop_group(ctx, asc, name):
    """Force-delete the group and wait until it no longer lists, so its template outlives it."""
    _quiet_delete(
        lambda: asc.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True),
        "not found")
    stop = time.monotonic() + max(60.0, min(600.0, (ctx.time_left() or 600.0) - 30))
    pause = 1.0
    while asc.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]:
        if time.monotonic() > stop:
            raise AssertionError(f"group {name} still lists after its delete")
        time.sleep(pause)
        pause = min(pause * 2, 10.0)


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A metrics list naming one valid and one unknown metric is refused as a whole, on enable
    and on disable: the valid name is neither switched on nor switched off by the refused call.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/ec2-auto-scaling-metrics.html
    """
    asc = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    marker = [{"Key": "sim2real", "Value": CHECK}]

    template = ctx.unique_name("sim2real-mlist-lt-")
    image = ssm.get_parameter(Name=_AMI)["Parameter"]["Value"]
    ec2.create_launch_template(
        LaunchTemplateName=template,
        LaunchTemplateData={"ImageId": image, "InstanceType": "t3.micro"},
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": marker}],
    )
    ctx.on_cleanup(lambda t=template: _quiet_delete(
        lambda: ec2.delete_launch_template(LaunchTemplateName=t), "does not exist"))

    group = ctx.unique_name("sim2real-mlist-asg-")
    asc.create_auto_scaling_group(
        AutoScalingGroupName=group, MinSize=0, MaxSize=1, DesiredCapacity=0,
        LaunchTemplate={"LaunchTemplateName": template, "Version": "$Latest"},
        VPCZoneIdentifier=ctx.network().subnet_ids[0],
        Tags=[{"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": True}],
    )
    ctx.on_cleanup(lambda g=group: _drop_group(ctx, asc, g))

    def enabled():
        found = asc.describe_auto_scaling_groups(AutoScalingGroupNames=[group])["AutoScalingGroups"]
        assert len(found) == 1, f"the group lists {len(found)} times, expected once"
        return sorted((m["Metric"], m["Granularity"]) for m in found[0]["EnabledMetrics"])

    got = _refused(lambda: asc.enable_metrics_collection(
        AutoScalingGroupName=group, Granularity="1Minute", Metrics=["GroupMaxSize", _BOGUS]))
    _assert_refusal(got, "enabling a mixed list")
    assert enabled() == [], f"the refused enable left metrics on: {enabled()!r}"

    asc.enable_metrics_collection(
        AutoScalingGroupName=group, Granularity="1Minute", Metrics=["GroupMaxSize"])
    assert enabled() == [("GroupMaxSize", "1Minute")], (
        f"enabling the valid name alone gave {enabled()!r}"
    )

    got = _refused(lambda: asc.disable_metrics_collection(
        AutoScalingGroupName=group, Metrics=[_BOGUS, "GroupMaxSize"]))
    _assert_refusal(got, "disabling a mixed list")
    assert enabled() == [("GroupMaxSize", "1Minute")], (
        f"the refused disable changed the enabled metrics to {enabled()!r}"
    )

    asc.disable_metrics_collection(AutoScalingGroupName=group, Metrics=["GroupMaxSize"])
    assert enabled() == [], f"disabling the valid name alone left {enabled()!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
