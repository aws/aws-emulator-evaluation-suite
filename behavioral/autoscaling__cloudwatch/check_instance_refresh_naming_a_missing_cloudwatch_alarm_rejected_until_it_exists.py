"""instance-refresh-naming-a-missing-cloudwatch-alarm-rejected-until-it-exists."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "instance-refresh-naming-a-missing-cloudwatch-alarm-rejected-until-it-exists"
GROUP = "alerting"
SERVICES = ["autoscaling", "cloudwatch"]

_AMI = "resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_MISSING_ALARMS = "One or more of the following CloudWatch alarms do not exist or are not valid:"
_FINISHED = ("Successful", "Failed", "Cancelled", "RollbackSuccessful", "RollbackFailed")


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


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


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


def _refreshes(asg, group: str) -> list:
    return asg.describe_instance_refreshes(AutoScalingGroupName=group)["InstanceRefreshes"]


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:metrics",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """StartInstanceRefresh whose AlarmSpecification names a CloudWatch alarm that does not exist
    is refused and starts nothing; once the alarm exists and is OK the identical call returns an id.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/instance-refresh-rollback.html
    """
    asg = ctx.client("autoscaling")
    cloudwatch = ctx.client("cloudwatch")

    template = _launch_template(ctx)
    group = ctx.unique_name("sim2real-xsvc-asg-")
    asg.create_auto_scaling_group(
        AutoScalingGroupName=group,
        LaunchTemplate={"LaunchTemplateName": template, "Version": "$Latest"},
        MinSize=0,
        MaxSize=1,
        DesiredCapacity=0,
        VPCZoneIdentifier=ctx.network().subnet_ids[0],
        Tags=[{"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": True}],
    )
    ctx.on_cleanup(lambda: _delete_group(ctx, asg, group))

    alarm = ctx.unique_name("sim2real-xsvc-gate-")
    preferences = {"AlarmSpecification": {"Alarms": [alarm]}, "SkipMatching": False}

    def start():
        return asg.start_instance_refresh(
            AutoScalingGroupName=group, Strategy="Rolling", Preferences=preferences
        )

    assert _refreshes(asg, group) == [], "a new group already lists an instance refresh"
    assert _alarms_named(cloudwatch, alarm) == [], f"alarm {alarm} exists before it is created"

    code, message = _refused(start)
    assert code == "ValidationError", (
        f"StartInstanceRefresh naming a missing alarm answered code {code!r}: {message!r}"
    )
    assert message.startswith(_MISSING_ALARMS) and message.endswith(f"[{alarm}]"), (
        f"StartInstanceRefresh naming the missing alarm {alarm} answered {message!r}"
    )
    for read in range(3):
        listed = _refreshes(asg, group)
        assert listed == [], (
            f"the refused StartInstanceRefresh still left a refresh (read {read + 1} of 3): "
            f"{[(r['InstanceRefreshId'], r['Status']) for r in listed]!r}"
        )
        time.sleep(2)

    cloudwatch.put_metric_alarm(
        AlarmName=alarm,
        Namespace="AWS/EC2",
        MetricName="CPUUtilization",
        Dimensions=[{"Name": "AutoScalingGroupName", "Value": group}],
        Statistic="Average",
        Period=60,
        EvaluationPeriods=1,
        Threshold=90.0,
        ComparisonOperator="GreaterThanThreshold",
        TreatMissingData="notBreaching",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: cloudwatch.delete_alarms(AlarmNames=[alarm]),
                             "ResourceNotFound"))
    # A new alarm starts in INSUFFICIENT_DATA, which a refresh also refuses; with no data and
    # missing data treated as not breaching, its own evaluation lands on OK as well.
    cloudwatch.set_alarm_state(AlarmName=alarm, StateValue="OK", StateReason="refresh gate open")
    _wait_for(ctx, lambda: [a["StateValue"] for a in _alarms_named(cloudwatch, alarm)],
              lambda s: s == ["OK"], f"alarm {alarm} to read OK")

    refresh_id = start()["InstanceRefreshId"]
    assert isinstance(refresh_id, str) and refresh_id, f"InstanceRefreshId was {refresh_id!r}"
    listed = _wait_for(
        ctx,
        lambda: asg.describe_instance_refreshes(
            AutoScalingGroupName=group, InstanceRefreshIds=[refresh_id]
        )["InstanceRefreshes"],
        lambda rows: len(rows) == 1 and rows[0]["Status"] in _FINISHED,
        f"refresh {refresh_id} to finish",
        timeout_s=600,
    )
    row = listed[0]
    assert row["InstanceRefreshId"] == refresh_id, "DescribeInstanceRefreshes returned another id"
    assert row["Status"] == "Successful", (
        f"the refresh of a group with no instances ended {row['Status']!r}: "
        f"{row.get('StatusReason')!r}"
    )
    assert row["Preferences"]["AlarmSpecification"] == {"Alarms": [alarm]}, (
        f"the refresh carries alarm specification {row['Preferences'].get('AlarmSpecification')!r}"
    )
    every = [r["InstanceRefreshId"] for r in _refreshes(asg, group)]
    assert every == [refresh_id], f"the group lists refreshes {every!r}, expected only the accepted one"


def _alarms_named(cloudwatch, name: str) -> list:
    return cloudwatch.describe_alarms(AlarmNames=[name])["MetricAlarms"]


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
