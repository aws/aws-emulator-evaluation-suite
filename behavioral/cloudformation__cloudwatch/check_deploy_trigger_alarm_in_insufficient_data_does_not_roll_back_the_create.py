"""deploy-trigger-alarm-in-insufficient-data-does-not-roll-back-the-create."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-trigger-alarm-in-insufficient-data-does-not-roll-back-the-create"
GROUP = "deploy"
SERVICES = ["cloudformation", "cloudwatch"]

_LABEL = [{"Key": "sim2real", "Value": CHECK}]
_WATCH_MIN = 3


def _teardown(undo, *not_found: str):
    """Run ``undo()`` at cleanup; a code outside ``not_found`` propagates."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(ctx, read, limit_s: float, label: str):
    """Poll ``read`` every two seconds until it is truthy, within the check's remaining time."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    stop = time.monotonic() + max(5.0, min(limit_s, left - 45.0))
    while True:
        value = read()
        if value:
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"gave up waiting for {label}")
        time.sleep(2)


def _alarm(cw, name: str, namespace: str, missing: str) -> None:
    """A 10-second alarm on an unpublished metric; its missing-data treatment sets its state."""
    cw.put_metric_alarm(
        AlarmName=name, Namespace=namespace, MetricName="Idle", Statistic="Average",
        Period=10, EvaluationPeriods=1, Threshold=100.0,
        ComparisonOperator="GreaterThanOrEqualToThreshold", TreatMissingData=missing,
        ActionsEnabled=False, Tags=_LABEL,
    )


def _state_of(cw, name: str) -> str:
    alarms = cw.describe_alarms(AlarmNames=[name], AlarmTypes=["MetricAlarm"])["MetricAlarms"]
    assert len(alarms) == 1, f"DescribeAlarms for {name} returned {len(alarms)} alarms"
    return alarms[0]["StateValue"]


def _body(board: str) -> str:
    widget = {"type": "text", "x": 0, "y": 0, "width": 6, "height": 2,
              "properties": {"markdown": "rollback trigger leg"}}
    return json.dumps({"Resources": {"Panel": {
        "Type": "AWS::CloudWatch::Dashboard",
        "Properties": {"DashboardName": board, "DashboardBody": json.dumps({"widgets": [widget]})},
    }}})


def _remove_stack(cf, stack_id: str) -> None:
    """DeleteStack, then poll by id until DELETE_COMPLETE; DELETE_FAILED or a timeout raises."""
    cf.delete_stack(StackName=stack_id)
    stop = time.monotonic() + 240.0
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status == "DELETE_COMPLETE":
            return
        if status == "DELETE_FAILED" or time.monotonic() > stop:
            raise RuntimeError(f"stack delete stopped at {status!r}")
        time.sleep(2)


def _settled(cf, stack_id: str):
    stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
    return None if stack["StackStatus"].endswith("_IN_PROGRESS") else stack


def _panel_ready(cf, stack_id: str) -> bool:
    try:
        detail = cf.describe_stack_resource(StackName=stack_id, LogicalResourceId="Panel")
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ValidationError":
            return False
        raise
    return detail["StackResourceDetail"]["ResourceStatus"] == "CREATE_COMPLETE"


# timing:real-time — metric: 180 s https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/using-cfn-rollback-triggers.html
@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:deploy", "plane:control", "timing:real-time")
def run(ctx) -> None:
    """A trigger alarm that goes from OK to INSUFFICIENT_DATA during the monitoring period does
    not roll the CreateStack back, while a twin stack whose trigger is in ALARM rolls back.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/using-cfn-rollback-triggers.html
    """
    cf = ctx.client("cloudformation")
    cw = ctx.client("cloudwatch")
    base = ctx.unique_name("sim2real-xsvc-rbins-")
    namespace = f"Sim2Real/{base}"
    quiet, firing = f"{base}-quiet", f"{base}-firing"
    _alarm(cw, quiet, namespace, "notBreaching")
    ctx.on_cleanup(_teardown(lambda: cw.delete_alarms(AlarmNames=[quiet]), "ResourceNotFound"))
    _alarm(cw, firing, namespace, "breaching")
    ctx.on_cleanup(_teardown(lambda: cw.delete_alarms(AlarmNames=[firing]), "ResourceNotFound"))
    arns = {}
    for name in (quiet, firing):
        arn = _wait_for(ctx, lambda n=name: [m["AlarmArn"] for m in cw.describe_alarms(
            AlarmNames=[n])["MetricAlarms"]], 60.0, f"{name} to be listed")[0]
        assert re.fullmatch(
            rf"arn:[^:]+:cloudwatch:{re.escape(ctx.region)}:{ctx.account}:alarm:{re.escape(name)}",
            arn), f"alarm ARN has an unexpected form: {arn!r}"
        arns[name] = arn

    _wait_for(ctx, lambda: _state_of(cw, quiet) == "OK", 180.0, f"{quiet} to reach OK")
    _wait_for(ctx, lambda: _state_of(cw, firing) == "ALARM", 180.0, f"{firing} to reach ALARM")

    stacks = {}
    for name in (quiet, firing):
        stack_id = cf.create_stack(
            StackName=f"{name}-stack", TemplateBody=_body(f"{name}-panel"), Tags=_LABEL,
            RollbackConfiguration={
                "RollbackTriggers": [{"Arn": arns[name], "Type": "AWS::CloudWatch::Alarm"}],
                "MonitoringTimeInMinutes": _WATCH_MIN,
            },
        )["StackId"]
        ctx.on_cleanup(lambda s=stack_id: _remove_stack(cf, s))
        assert re.fullmatch(
            rf"arn:[^:]+:cloudformation:{re.escape(ctx.region)}:{ctx.account}:stack/"
            rf"{re.escape(name)}-stack/[0-9a-f-]{{36}}", stack_id), f"stack id form: {stack_id!r}"
        stacks[name] = stack_id

    _wait_for(ctx, lambda: _panel_ready(cf, stacks[quiet]), 240.0, "the quiet leg's dashboard")
    # Missing data is now left missing, so the quiet trigger falls to INSUFFICIENT_DATA.
    _alarm(cw, quiet, namespace, "missing")
    _wait_for(ctx, lambda: _state_of(cw, quiet) == "INSUFFICIENT_DATA", 180.0,
              f"{quiet} to reach INSUFFICIENT_DATA")

    ends = {n: _wait_for(ctx, lambda s=s: _settled(cf, s), 600.0, f"{n} stack to settle")
            for n, s in stacks.items()}
    assert ends[quiet]["StackStatus"] == "CREATE_COMPLETE", (
        f"INSUFFICIENT_DATA trigger leg ended {ends[quiet]['StackStatus']!r}, "
        "expected CREATE_COMPLETE")
    assert ends[firing]["StackStatus"] == "ROLLBACK_COMPLETE", (
        f"ALARM trigger leg ended {ends[firing]['StackStatus']!r}, expected ROLLBACK_COMPLETE")
    assert _state_of(cw, quiet) == "INSUFFICIENT_DATA", "the quiet trigger left INSUFFICIENT_DATA"

    panel = cw.get_dashboard(DashboardName=f"{quiet}-panel")
    widgets = json.loads(panel["DashboardBody"])["widgets"]
    assert [w["properties"]["markdown"] for w in widgets] == ["rollback trigger leg"], (
        f"completed stack's dashboard body is {panel['DashboardBody']!r}")
    try:
        cw.get_dashboard(DashboardName=f"{firing}-panel")
        raise AssertionError(f"dashboard {firing}-panel survived its stack's rollback")
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    assert got == ("ResourceNotFound", f"Dashboard {firing}-panel does not exist"), (
        f"reading the rolled-back dashboard gave {got!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
