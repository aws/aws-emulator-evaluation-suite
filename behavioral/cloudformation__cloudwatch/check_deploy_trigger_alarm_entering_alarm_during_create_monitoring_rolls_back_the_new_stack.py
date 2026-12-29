"""deploy-trigger-alarm-entering-alarm-during-create-monitoring-rolls-back-the-new-stack."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-trigger-alarm-entering-alarm-during-create-monitoring-rolls-back-the-new-stack"
GROUP = "deploy"
SERVICES = ["cloudformation", "cloudwatch"]

_LABEL = [{"Key": "sim2real", "Value": CHECK}]
_WATCH_MIN = 3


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


def _budget(ctx, want_s: float) -> float:
    left = ctx.time_left()
    left = 900.0 if left is None else left
    return max(5.0, min(want_s, left - 45.0))


def _until(ctx, probe, want_s: float, what: str):
    """Call ``probe`` until it returns something truthy; raise naming ``what`` when time runs out."""
    deadline = time.monotonic() + _budget(ctx, want_s)
    while True:
        got = probe()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}")
        time.sleep(2)


def _put_alarm(cw, name: str, namespace: str, missing: str) -> None:
    """An alarm on a metric nothing publishes, so ``missing`` alone decides its state."""
    cw.put_metric_alarm(
        AlarmName=name, Namespace=namespace, MetricName="Pending", Statistic="Maximum",
        Period=10, EvaluationPeriods=1, Threshold=0.0,
        ComparisonOperator="GreaterThanThreshold", TreatMissingData=missing,
        ActionsEnabled=False, Tags=_LABEL,
    )


def _state(cw, name: str) -> str:
    return cw.describe_alarms(AlarmNames=[name], AlarmTypes=["MetricAlarm"])["MetricAlarms"][0][
        "StateValue"]


def _template(board: str) -> str:
    return json.dumps({"Resources": {"Board": {
        "Type": "AWS::CloudWatch::Dashboard",
        "Properties": {"DashboardName": board, "DashboardBody": json.dumps({"widgets": []})},
    }}})


def _drop_stack(cf, stack_id: str) -> None:
    """Delete the stack and read it back until DELETE_COMPLETE; any other end raises."""
    cf.delete_stack(StackName=stack_id)
    deadline = time.monotonic() + 240.0
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status == "DELETE_COMPLETE":
            return
        if status == "DELETE_FAILED" or time.monotonic() > deadline:
            raise RuntimeError(f"stack delete ended at {status!r}")
        time.sleep(2)


def _final(cf, stack_id: str):
    """The stack once its status is no longer an in-progress one."""
    stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
    return None if stack["StackStatus"].endswith("_IN_PROGRESS") else stack


def _board_created(cf, stack_id: str) -> bool:
    try:
        res = cf.describe_stack_resource(StackName=stack_id, LogicalResourceId="Board")
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ValidationError":
            return False
        raise
    return res["StackResourceDetail"]["ResourceStatus"] == "CREATE_COMPLETE"


# timing:real-time — metric: 180 s https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/using-cfn-rollback-triggers.html
@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:deploy", "plane:control", "timing:real-time")
def run(ctx) -> None:
    """A trigger alarm that turns ALARM after the resources are created, inside the monitoring
    period, rolls the CreateStack back and deletes the dashboard; the twin stack whose trigger
    stays OK completes and keeps its dashboard.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/using-cfn-rollback-triggers.html
    """
    cf = ctx.client("cloudformation")
    cw = ctx.client("cloudwatch")
    base = ctx.unique_name("sim2real-xsvc-rbmon-")
    namespace = f"Sim2Real/{base}"
    legs = {}
    for leg in ("breach", "steady"):
        alarm = f"{base}-{leg}-alarm"
        _put_alarm(cw, alarm, namespace, "notBreaching")
        ctx.on_cleanup(_teardown(lambda a=alarm: cw.delete_alarms(AlarmNames=[a]),
                                 "ResourceNotFound"))
        arn = _until(ctx, lambda a=alarm: [m["AlarmArn"] for m in cw.describe_alarms(
            AlarmNames=[a])["MetricAlarms"]], 60.0, f"{alarm} to be listed")[0]
        assert re.fullmatch(
            rf"arn:[^:]+:cloudwatch:{re.escape(ctx.region)}:{ctx.account}:alarm:{re.escape(alarm)}",
            arn), f"alarm ARN has an unexpected form: {arn!r}"
        legs[leg] = {"alarm": alarm, "arn": arn, "board": f"{base}-{leg}-board"}

    for leg in legs.values():
        _until(ctx, lambda a=leg["alarm"]: _state(cw, a) == "OK", 180.0, f"{leg['alarm']} OK")

    for leg, spec in legs.items():
        stack_id = cf.create_stack(
            StackName=f"{base}-{leg}", TemplateBody=_template(spec["board"]), Tags=_LABEL,
            RollbackConfiguration={
                "RollbackTriggers": [{"Arn": spec["arn"], "Type": "AWS::CloudWatch::Alarm"}],
                "MonitoringTimeInMinutes": _WATCH_MIN,
            },
        )["StackId"]
        ctx.on_cleanup(lambda s=stack_id: _drop_stack(cf, s))
        assert re.fullmatch(
            rf"arn:[^:]+:cloudformation:{re.escape(ctx.region)}:{ctx.account}:stack/"
            rf"{re.escape(base)}-{leg}/[0-9a-f-]{{36}}", stack_id), f"stack id form: {stack_id!r}"
        spec["stack"] = stack_id

    breach = legs["breach"]
    _until(ctx, lambda: _board_created(cf, breach["stack"]), 240.0, "the breach leg's dashboard")
    board = cw.get_dashboard(DashboardName=breach["board"])
    assert board["DashboardName"] == breach["board"], f"dashboard read back {board!r}"

    # Missing data now counts as breaching, so the alarm goes to ALARM while CloudFormation watches.
    _put_alarm(cw, breach["alarm"], namespace, "breaching")
    _until(ctx, lambda: _state(cw, breach["alarm"]) == "ALARM", 180.0, "the trigger to reach ALARM")

    ends = {leg: _until(ctx, lambda s=spec["stack"]: _final(cf, s), 600.0, f"{leg} stack to settle")
            for leg, spec in legs.items()}
    assert ends["breach"]["StackStatus"] == "ROLLBACK_COMPLETE", (
        f"breach leg ended {ends['breach']['StackStatus']!r}, expected ROLLBACK_COMPLETE")
    assert ends["steady"]["StackStatus"] == "CREATE_COMPLETE", (
        f"steady leg ended {ends['steady']['StackStatus']!r}, expected CREATE_COMPLETE")

    events = [e for page in cf.get_paginator("describe_stack_events").paginate(
        StackName=breach["stack"]) for e in page["StackEvents"]][::-1]
    marks = [(e["LogicalResourceId"], e["ResourceStatus"]) for e in events]
    created = marks.index(("Board", "CREATE_COMPLETE")) if ("Board", "CREATE_COMPLETE") in marks else -1
    stack_name = f"{base}-breach"
    rolled = (marks.index((stack_name, "ROLLBACK_IN_PROGRESS"))
              if (stack_name, "ROLLBACK_IN_PROGRESS") in marks else -1)
    assert 0 <= created < rolled, f"the dashboard was not created before the rollback: {marks!r}"
    assert ("Board", "DELETE_COMPLETE") in marks[rolled:], (
        f"the rollback did not delete the dashboard: {marks!r}")

    try:
        cw.get_dashboard(DashboardName=breach["board"])
        raise AssertionError(f"dashboard {breach['board']} still exists after the rollback")
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    assert got == ("ResourceNotFound", f"Dashboard {breach['board']} does not exist"), (
        f"reading the rolled-back dashboard gave {got!r}")

    kept = cw.get_dashboard(DashboardName=legs["steady"]["board"])
    assert kept["DashboardName"] == legs["steady"]["board"], f"steady dashboard read {kept!r}"
    assert _state(cw, legs["steady"]["alarm"]) == "OK", "the steady trigger left OK"
    watched = ends["steady"]["RollbackConfiguration"]
    assert watched.get("RollbackTriggers") == [
        {"Arn": legs["steady"]["arn"], "Type": "AWS::CloudWatch::Alarm"}] and watched.get(
        "MonitoringTimeInMinutes") == _WATCH_MIN, f"stack rollback configuration {watched!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
