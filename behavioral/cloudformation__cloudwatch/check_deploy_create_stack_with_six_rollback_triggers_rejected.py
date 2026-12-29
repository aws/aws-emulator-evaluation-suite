"""deploy-create-stack-with-six-rollback-triggers-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-create-stack-with-six-rollback-triggers-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "cloudwatch"]

_LABEL = [{"Key": "sim2real", "Value": CHECK}]
_HEAD = "1 validation error detected: Value '["
_TAIL = ("]' at 'rollbackConfiguration.rollbackTriggers' failed to satisfy constraint: "
         "Member must have length less than or equal to 5")


def _teardown(undo, *not_found: str):
    """Wrap ``undo`` for cleanup so that only the given not-found codes are tolerated."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _gauge(cw, name: str, namespace: str) -> str:
    cw.put_metric_alarm(
        AlarmName=name, Namespace=namespace, MetricName="Depth", Statistic="Maximum",
        Period=60, EvaluationPeriods=1, Threshold=1000.0,
        ComparisonOperator="GreaterThanThreshold", ActionsEnabled=False, Tags=_LABEL,
    )
    return name


def _listed_arn(cw, name: str) -> str:
    """The alarm's ARN once DescribeAlarms lists it, read every 2 s for up to a minute."""
    limit = time.monotonic() + 60.0
    while True:
        found = cw.describe_alarms(AlarmNames=[name])["MetricAlarms"]
        if found:
            return found[0]["AlarmArn"]
        if time.monotonic() > limit:
            raise AssertionError(f"DescribeAlarms never listed {name}")
        time.sleep(2)


def _sheet(board: str) -> str:
    return json.dumps({"Resources": {"Sheet": {
        "Type": "AWS::CloudWatch::Dashboard",
        "Properties": {"DashboardName": board, "DashboardBody": json.dumps({"widgets": []})},
    }}})


def _purge_stack(cf, stack_id: str) -> None:
    """Delete the stack by id, then read it until DELETE_COMPLETE; other ends raise."""
    cf.delete_stack(StackName=stack_id)
    limit = time.monotonic() + 240.0
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status == "DELETE_COMPLETE":
            return
        if status == "DELETE_FAILED" or time.monotonic() > limit:
            raise RuntimeError(f"stack delete halted at {status!r}")
        time.sleep(2)


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; a success raises with what it returned."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateStack refuses a RollbackConfiguration with six alarm triggers, above the limit of
    five, and creates no stack or dashboard; the same request with five of them completes.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/using-cfn-rollback-triggers.html
    """
    cf = ctx.client("cloudformation")
    cw = ctx.client("cloudwatch")
    base = ctx.unique_name("sim2real-xsvc-rbsix-")
    namespace = f"Sim2Real/{base}"
    triggers = []
    for i in range(6):
        name = _gauge(cw, f"{base}-g{i}", namespace)
        ctx.on_cleanup(_teardown(lambda n=name: cw.delete_alarms(AlarmNames=[n]),
                                 "ResourceNotFound"))
        arn = _listed_arn(cw, name)
        assert re.fullmatch(
            rf"arn:[^:]+:cloudwatch:{re.escape(ctx.region)}:{ctx.account}:alarm:{re.escape(name)}",
            arn), f"alarm ARN has an unexpected form: {arn!r}"
        triggers.append({"Arn": arn, "Type": "AWS::CloudWatch::Alarm"})

    over, under = f"{base}-six", f"{base}-five"
    accepted = []

    def attempt():
        made = cf.create_stack(
            StackName=over, TemplateBody=_sheet(f"{over}-sheet"), Tags=_LABEL,
            RollbackConfiguration={"RollbackTriggers": triggers, "MonitoringTimeInMinutes": 0},
        )
        accepted.append(made["StackId"])
        ctx.on_cleanup(lambda s=made["StackId"]: _purge_stack(cf, s))
        return made

    code, message = _refusal(attempt)
    assert code == "ValidationError" and message.startswith(_HEAD) and message.endswith(_TAIL), (
        f"six triggers were refused with {(code, message)!r}")
    assert not accepted, "the six-trigger stack was created"

    gone = _refusal(lambda: cf.describe_stacks(StackName=over))
    assert gone == ("ValidationError", f"Stack with id {over} does not exist"), (
        f"reading the refused stack gave {gone!r}")
    board = _refusal(lambda: cw.get_dashboard(DashboardName=f"{over}-sheet"))
    assert board == ("ResourceNotFound", f"Dashboard {over}-sheet does not exist"), (
        f"reading the refused stack's dashboard gave {board!r}")

    stack_id = cf.create_stack(
        StackName=under, TemplateBody=_sheet(f"{under}-sheet"), Tags=_LABEL,
        RollbackConfiguration={"RollbackTriggers": triggers[:5], "MonitoringTimeInMinutes": 0},
    )["StackId"]
    ctx.on_cleanup(lambda: _purge_stack(cf, stack_id))
    cf.get_waiter("stack_create_complete").wait(
        StackName=stack_id, WaiterConfig={"Delay": 2, "MaxAttempts": 120})
    stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
    assert stack["StackStatus"] == "CREATE_COMPLETE", f"five-trigger stack {stack['StackStatus']!r}"
    held = sorted(stack["RollbackConfiguration"].get("RollbackTriggers", []),
                  key=lambda t: t["Arn"])
    sent = sorted(triggers[:5], key=lambda t: t["Arn"])
    assert held == sent, f"the stack holds triggers {held!r}, expected the five sent"
    sheet = cw.get_dashboard(DashboardName=f"{under}-sheet")
    assert sheet["DashboardName"] == f"{under}-sheet", f"dashboard read back {sheet!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
