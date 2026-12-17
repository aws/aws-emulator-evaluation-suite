"""enable-metrics-with-one-unknown-name-among-valid-ones-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "enable-metrics-with-one-unknown-name-among-valid-ones-rejected"
GROUP = "metrics-collection"
SERVICES = ["autoscaling"]

_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_NAMED = [
    "GroupMinSize",
    "GroupMaxSize",
    "GroupDesiredCapacity",
    "GroupInServiceInstances",
    "GroupTotalInstances",
]
_UNKNOWN = "GroupSpareInstances"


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


def _wait_until(read, ready, what: str, *, budget_s: float = 120.0):
    """Return ``read()`` once ``ready`` holds for it; raise naming ``what`` at the deadline."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        value = read()
        if ready(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold within {budget_s}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 2, 8.0)


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _enabled(asg, group: str) -> dict:
    groups = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[group])["AutoScalingGroups"]
    assert len(groups) == 1, f"describing {group!r} returned {len(groups)} groups"
    return {m["Metric"]: m["Granularity"] for m in groups[0].get("EnabledMetrics", [])}


def _delete_group(asg, name: str) -> None:
    asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    _wait_until(
        lambda: asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"],
        lambda groups: groups == [],
        f"deletion of group {name}",
        budget_s=600.0,
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """EnableMetricsCollection whose Metrics list holds five valid names and one unknown name is
    refused as a whole and enables none of the five; the five alone are then enabled exactly.
    """
    asg = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    net = ctx.network()

    ami = ctx.client("ssm").get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    lt_id = ec2.create_launch_template(
        LaunchTemplateName=ctx.unique_name("sim2real-mmix-lt-"),
        LaunchTemplateData={"ImageId": ami, "InstanceType": "t3.micro"},
        TagSpecifications=[
            {"ResourceType": "launch-template", "Tags": [{"Key": "sim2real", "Value": CHECK}]}
        ],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(
        _teardown(
            lambda: ec2.delete_launch_template(LaunchTemplateId=lt_id),
            "InvalidLaunchTemplateId.NotFound",
        )
    )

    group = ctx.unique_name("sim2real-mmix-asg-")
    asg.create_auto_scaling_group(
        AutoScalingGroupName=group,
        LaunchTemplate={"LaunchTemplateId": lt_id, "Version": "$Latest"},
        MinSize=0,
        MaxSize=1,
        DesiredCapacity=0,
        VPCZoneIdentifier=net.subnets[net.availability_zones[0]],
        Tags=[{"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": False}],
    )
    ctx.on_cleanup(_teardown(lambda: _delete_group(asg, group)))

    offered = [m["Metric"] for m in asg.describe_metric_collection_types()["Metrics"]]
    assert set(_NAMED) <= set(offered), f"the offered metrics {offered!r} lack one of {_NAMED!r}"
    assert _UNKNOWN not in offered, f"{_UNKNOWN!r} is unexpectedly an offered metric"
    assert _enabled(asg, group) == {}, "a new group already collects metrics"

    got = _refusal(
        lambda: asg.enable_metrics_collection(
            AutoScalingGroupName=group, Granularity="1Minute", Metrics=[*_NAMED, _UNKNOWN]
        )
    )
    want = ("ValidationError", f"Valid metrics collection types are: [{', '.join(offered)}].")
    assert got == want, f"a Metrics list with {_UNKNOWN!r} among valid names gave {got!r}, expected {want!r}"

    reads = [_enabled(asg, group) for _ in range(3)]
    assert reads == [{}, {}, {}], f"the refused call left metrics enabled: {reads!r}"

    asg.enable_metrics_collection(AutoScalingGroupName=group, Granularity="1Minute", Metrics=_NAMED)
    expected = {name: "1Minute" for name in _NAMED}
    enabled = _wait_until(
        lambda: _enabled(asg, group), lambda e: e == expected, "the five named metrics enabled"
    )
    assert enabled == expected, f"EnabledMetrics were {enabled!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
