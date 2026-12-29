"""deploy-composite-alarm-rollback-trigger-rolls-back-the-create-when-its-child-fires."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-composite-alarm-rollback-trigger-rolls-back-the-create-when-its-child-fires"
GROUP = "deploy"
SERVICES = ["cloudformation", "cloudwatch"]

_LABEL = [{"Key": "sim2real", "Value": CHECK}]
_WATCH_MIN = 3


def _teardown(undo, *not_found: str):
    """Cleanup wrapper: the listed not-found codes mean done, everything else is raised."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(ctx, check, cap_s: float, name: str):
    """Return the first truthy ``check()``, polling every 2 s; raise once the time is used up."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    end = time.monotonic() + max(5.0, min(cap_s, left - 45.0))
    while True:
        seen = check()
        if seen:
            return seen
        if time.monotonic() > end:
            raise AssertionError(f"no {name} before the deadline")
        time.sleep(2)


def _child(cw, name: str, namespace: str, missing: str) -> None:
    """A child alarm whose metric is never written, steered only by TreatMissingData."""
    cw.put_metric_alarm(
        AlarmName=name, Namespace=namespace, MetricName="Backlog", Statistic="Sum",
        Period=10, EvaluationPeriods=1, Threshold=5.0,
        ComparisonOperator="GreaterThanThreshold", TreatMissingData=missing,
        ActionsEnabled=False, Tags=_LABEL,
    )


def _composite_state(cw, name: str) -> str:
    found = cw.describe_alarms(AlarmNames=[name], AlarmTypes=["CompositeAlarm"])["CompositeAlarms"]
    assert len(found) == 1, f"DescribeAlarms found {len(found)} composite alarms named {name}"
    return found[0]["StateValue"]


def _stack_body(board: str) -> str:
    return json.dumps({"Resources": {"View": {
        "Type": "AWS::CloudWatch::Dashboard",
        "Properties": {"DashboardName": board, "DashboardBody": json.dumps({"widgets": []})},
    }}})


def _end_stack(cf, stack_id: str) -> None:
    """Delete by stack id and wait for DELETE_COMPLETE; a failed or stalled delete raises."""
    cf.delete_stack(StackName=stack_id)
    end = time.monotonic() + 240.0
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status == "DELETE_COMPLETE":
            return
        if status == "DELETE_FAILED" or time.monotonic() > end:
            raise RuntimeError(f"stack delete reached {status!r}")
        time.sleep(2)


def _done(cf, stack_id: str):
    stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
    return None if stack["StackStatus"].endswith("_IN_PROGRESS") else stack


def _view_created(cf, stack_id: str) -> bool:
    try:
        item = cf.describe_stack_resource(StackName=stack_id, LogicalResourceId="View")
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ValidationError":
            return False
        raise
    return item["StackResourceDetail"]["ResourceStatus"] == "CREATE_COMPLETE"


# timing:real-time — metric: 180 s https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/using-cfn-rollback-triggers.html
@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:deploy", "plane:control", "timing:real-time")
def run(ctx) -> None:
    """An AWS::CloudWatch::CompositeAlarm rollback trigger whose child alarm fires during the
    monitoring period rolls the CreateStack back; a twin composite whose child stays OK lets its
    stack complete.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/using-cfn-rollback-triggers.html
    """
    cf = ctx.client("cloudformation")
    cw = ctx.client("cloudwatch")
    base = ctx.unique_name("sim2real-xsvc-rbcmp-")
    namespace = f"Sim2Real/{base}"
    legs = {}
    for leg in ("fires", "holds"):
        child, parent = f"{base}-{leg}-child", f"{base}-{leg}-parent"
        _child(cw, child, namespace, "notBreaching")
        ctx.on_cleanup(_teardown(lambda c=child: cw.delete_alarms(AlarmNames=[c]),
                                 "ResourceNotFound"))
        cw.put_composite_alarm(AlarmName=parent, AlarmRule=f'ALARM("{child}")',
                               ActionsEnabled=False, Tags=_LABEL)
        ctx.on_cleanup(_teardown(lambda p=parent: cw.delete_alarms(AlarmNames=[p]),
                                 "ResourceNotFound"))
        arn = _poll(ctx, lambda p=parent: [a["AlarmArn"] for a in cw.describe_alarms(
            AlarmNames=[p], AlarmTypes=["CompositeAlarm"])["CompositeAlarms"]], 60.0,
            f"listing of {parent}")[0]
        assert re.fullmatch(
            rf"arn:[^:]+:cloudwatch:{re.escape(ctx.region)}:{ctx.account}:alarm:{re.escape(parent)}",
            arn), f"composite alarm ARN has an unexpected form: {arn!r}"
        legs[leg] = {"child": child, "parent": parent, "arn": arn, "board": f"{base}-{leg}-view"}

    for spec in legs.values():
        _poll(ctx, lambda p=spec["parent"]: _composite_state(cw, p) == "OK", 240.0,
              f"OK state on {spec['parent']}")

    for leg, spec in legs.items():
        stack_id = cf.create_stack(
            StackName=f"{base}-{leg}", TemplateBody=_stack_body(spec["board"]), Tags=_LABEL,
            RollbackConfiguration={
                "RollbackTriggers": [{"Arn": spec["arn"], "Type": "AWS::CloudWatch::CompositeAlarm"}],
                "MonitoringTimeInMinutes": _WATCH_MIN,
            },
        )["StackId"]
        ctx.on_cleanup(lambda s=stack_id: _end_stack(cf, s))
        assert re.fullmatch(
            rf"arn:[^:]+:cloudformation:{re.escape(ctx.region)}:{ctx.account}:stack/"
            rf"{re.escape(base)}-{leg}/[0-9a-f-]{{36}}", stack_id), f"stack id form: {stack_id!r}"
        spec["stack"] = stack_id

    fires = legs["fires"]
    _poll(ctx, lambda: _view_created(cf, fires["stack"]), 240.0, "dashboard of the firing leg")
    # The child now treats its missing data as breaching, which drives the composite to ALARM.
    _child(cw, fires["child"], namespace, "breaching")
    _poll(ctx, lambda: _composite_state(cw, fires["parent"]) == "ALARM", 240.0,
          f"ALARM state on {fires['parent']}")

    ends = {leg: _poll(ctx, lambda s=spec["stack"]: _done(cf, s), 600.0, f"settled {leg} stack")
            for leg, spec in legs.items()}
    assert ends["fires"]["StackStatus"] == "ROLLBACK_COMPLETE", (
        f"firing composite leg ended {ends['fires']['StackStatus']!r}, expected ROLLBACK_COMPLETE")
    assert ends["holds"]["StackStatus"] == "CREATE_COMPLETE", (
        f"quiet composite leg ended {ends['holds']['StackStatus']!r}, expected CREATE_COMPLETE")
    triggers = ends["holds"]["RollbackConfiguration"].get("RollbackTriggers")
    assert triggers == [{"Arn": legs["holds"]["arn"], "Type": "AWS::CloudWatch::CompositeAlarm"}], (
        f"completed stack reports rollback triggers {triggers!r}")

    try:
        cw.get_dashboard(DashboardName=fires["board"])
        raise AssertionError(f"dashboard {fires['board']} outlived the rollback")
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    assert got == ("ResourceNotFound", f"Dashboard {fires['board']} does not exist"), (
        f"reading the rolled-back dashboard gave {got!r}")
    kept = cw.get_dashboard(DashboardName=legs["holds"]["board"])
    assert kept["DashboardName"] == legs["holds"]["board"], f"kept dashboard read {kept!r}"
    assert _composite_state(cw, legs["holds"]["parent"]) == "OK", "the quiet composite left OK"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
