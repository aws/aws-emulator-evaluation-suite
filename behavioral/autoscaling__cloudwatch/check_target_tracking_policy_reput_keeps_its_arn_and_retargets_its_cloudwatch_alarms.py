"""target-tracking-policy-reput-keeps-its-arn-and-retargets-its-cloudwatch-alarms."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "target-tracking-policy-reput-keeps-its-arn-and-retargets-its-cloudwatch-alarms"
GROUP = "alerting"
SERVICES = ["autoscaling", "cloudwatch"]

_AMI = "resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_FIRST_TARGET = 40.0
_SECOND_TARGET = 65.0


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(ctx, read, done, what: str, timeout_s: float = 300):
    """Read until ``done(value)``; raise naming ``what`` and the last value when time runs out."""
    left = ctx.time_left()
    limit = min(timeout_s, left - 15) if left is not None else timeout_s
    deadline = time.monotonic() + max(limit, 5)
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}; last read {value!r}")
        time.sleep(2)


def _launch_template(ctx) -> str:
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-xsvc-lt-")
    ec2.create_launch_template(
        LaunchTemplateName=name,
        LaunchTemplateData={"ImageId": _AMI, "InstanceType": "t3.micro"},
        TagSpecifications=[
            {"ResourceType": "launch-template", "Tags": [{"Key": "sim2real", "Value": CHECK}]}
        ],
    )
    ctx.on_cleanup(_teardown(
        lambda: ec2.delete_launch_template(LaunchTemplateName=name),
        "InvalidLaunchTemplateName.NotFoundException",
    ))
    return name


def _groups_named(asg, name: str) -> list:
    return asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]


def _delete_group(ctx, asg, name: str) -> None:
    """Force-delete the group and wait until it no longer describes."""
    if not _groups_named(asg, name):
        return
    asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    _wait_for(ctx, lambda: _groups_named(asg, name), lambda g: not g,
              f"group {name} to be deleted", timeout_s=900)


def _empty_group(ctx, template: str) -> str:
    asg = ctx.client("autoscaling")
    name = ctx.unique_name("sim2real-xsvc-asg-")
    subnet = ctx.network().subnet_ids[0]
    asg.create_auto_scaling_group(
        AutoScalingGroupName=name,
        LaunchTemplate={"LaunchTemplateName": template, "Version": "$Latest"},
        MinSize=0,
        MaxSize=1,
        DesiredCapacity=0,
        VPCZoneIdentifier=subnet,
        Tags=[{"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": True}],
    )
    ctx.on_cleanup(lambda: _delete_group(ctx, asg, name))
    return name


def _put_cpu_policy(asg, group: str, policy: str, target: float) -> dict:
    return asg.put_scaling_policy(
        AutoScalingGroupName=group,
        PolicyName=policy,
        PolicyType="TargetTrackingScaling",
        TargetTrackingConfiguration={
            "PredefinedMetricSpecification": {"PredefinedMetricType": "ASGAverageCPUUtilization"},
            "TargetValue": target,
        },
    )


def _alarms(cloudwatch, names: list[str]) -> dict:
    found = cloudwatch.describe_alarms(AlarmNames=names, AlarmTypes=["MetricAlarm"])
    return {a["AlarmName"]: a for a in found["MetricAlarms"]}


def _high_alarm(alarms: dict) -> dict:
    high = [a for a in alarms.values() if a["ComparisonOperator"] == "GreaterThanThreshold"]
    assert len(high) == 1, (
        f"expected exactly one scale-out alarm (GreaterThanThreshold), got "
        f"{[(a['AlarmName'], a['ComparisonOperator']) for a in alarms.values()]!r}"
    )
    return high[0]


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:metrics",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """Re-putting a target tracking policy with a new target keeps the PolicyARN it returned, and
    the CloudWatch alarms it manages move to the new threshold with that ARN still their action.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/as-scaling-target-tracking.html
    """
    asg = ctx.client("autoscaling")
    cloudwatch = ctx.client("cloudwatch")

    template = _launch_template(ctx)
    group = _empty_group(ctx, template)
    policy = ctx.unique_name("sim2real-xsvc-tt-")

    first = _put_cpu_policy(asg, group, policy, _FIRST_TARGET)
    arn = first["PolicyARN"]
    first_names = sorted(a["AlarmName"] for a in first["Alarms"])
    assert len(first_names) == 2, f"a target tracking policy owns two alarms, got {first_names!r}"

    alarms = _wait_for(ctx, lambda: _alarms(cloudwatch, first_names),
                       lambda a: sorted(a) == first_names,
                       f"CloudWatch to describe the policy's alarms {first_names!r}")
    for alarm in alarms.values():
        assert alarm["AlarmActions"] == [arn], (
            f"alarm {alarm['AlarmName']} acts on {alarm['AlarmActions']!r}, expected only the "
            f"policy's ARN"
        )
    high = _high_alarm(alarms)
    assert high["Threshold"] == _FIRST_TARGET, (
        f"the scale-out alarm's threshold is {high['Threshold']!r}, expected the target "
        f"{_FIRST_TARGET!r}"
    )

    second = _put_cpu_policy(asg, group, policy, _SECOND_TARGET)
    assert second["PolicyARN"] == arn, (
        "re-putting the same policy name returned a different PolicyARN than the first put"
    )
    second_names = sorted(a["AlarmName"] for a in second["Alarms"])
    assert len(second_names) == 2, f"after the re-put the policy owns {second_names!r}"

    described = asg.describe_policies(AutoScalingGroupName=group, PolicyNames=[policy])
    rows = described["ScalingPolicies"]
    assert [p["PolicyARN"] for p in rows] == [arn], (
        f"DescribePolicies lists {len(rows)} policies for the name, expected the one ARN"
    )
    assert rows[0]["TargetTrackingConfiguration"]["TargetValue"] == _SECOND_TARGET, (
        f"DescribePolicies reports target {rows[0]['TargetTrackingConfiguration']!r}, expected "
        f"{_SECOND_TARGET!r}"
    )
    assert sorted(a["AlarmName"] for a in rows[0]["Alarms"]) == second_names, (
        f"DescribePolicies lists alarms {rows[0]['Alarms']!r}, expected {second_names!r}"
    )

    retargeted = _wait_for(
        ctx, lambda: _alarms(cloudwatch, second_names),
        lambda a: sorted(a) == second_names and _high_alarm(a)["Threshold"] == _SECOND_TARGET,
        f"the scale-out alarm to move to threshold {_SECOND_TARGET!r}",
    )
    for alarm in retargeted.values():
        assert alarm["AlarmActions"] == [arn], (
            f"after the re-put, alarm {alarm['AlarmName']} acts on {alarm['AlarmActions']!r}, "
            f"expected only the unchanged policy ARN"
        )
        assert alarm["Dimensions"] == [{"Name": "AutoScalingGroupName", "Value": group}], (
            f"alarm {alarm['AlarmName']} watches {alarm['Dimensions']!r}, expected the group"
        )
    low = [a for a in retargeted.values() if a["ComparisonOperator"] == "LessThanThreshold"]
    assert len(low) == 1 and low[0]["Threshold"] < _SECOND_TARGET, (
        f"expected one scale-in alarm below the new target, got "
        f"{[(a['ComparisonOperator'], a['Threshold']) for a in retargeted.values()]!r}"
    )

    asg.delete_policy(AutoScalingGroupName=group, PolicyName=policy)
    gone = _wait_for(ctx, lambda: _alarms(cloudwatch, second_names), lambda a: not a,
                     "CloudWatch to drop the deleted policy's alarms")
    assert gone == {}, f"alarms of the deleted policy still describe: {sorted(gone)!r}"
    remaining = asg.describe_policies(AutoScalingGroupName=group)["ScalingPolicies"]
    assert remaining == [], f"the deleted policy still lists: {[p['PolicyName'] for p in remaining]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
