"""distributed-map-failure-count-path-negative-rejected-at-run-time."""
from __future__ import annotations

import json
import time
from concurrent.futures import ThreadPoolExecutor

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "distributed-map-failure-count-path-negative-rejected-at-run-time"
GROUP = "error_handling"
SERVICES = ["stepfunctions"]

_NEGATIVE_CAUSE = (
    "An error occurred while executing the state 'Admit' (entered at the event id #2). "
    "ToleratedFailureCount cannot be negative."
)
_TICKETS = [{"seat": "A1", "void": False}, {"seat": "A2", "void": True}, {"seat": "A3", "void": False}]


def _flow() -> dict:
    """Admit tickets in a Distributed Map whose failure budget is read from ``$.allowance``."""
    return {
        "StartAt": "Admit",
        "States": {
            "Admit": {
                "Type": "Map",
                "ItemsPath": "$.tickets",
                "ToleratedFailureCountPath": "$.allowance",
                "ItemProcessor": {
                    "ProcessorConfig": {"Mode": "DISTRIBUTED", "ExecutionType": "EXPRESS"},
                    "StartAt": "Scan",
                    "States": {
                        "Scan": {
                            "Type": "Choice",
                            "Choices": [{"Variable": "$.void", "BooleanEquals": True,
                                         "Next": "Turnstile"}],
                            "Default": "Enter",
                        },
                        "Turnstile": {"Type": "Fail", "Error": "Ticket.Void", "Cause": "void"},
                        "Enter": {"Type": "Pass", "End": True},
                    },
                },
                "ResultPath": "$.admitted",
                "End": True,
            }
        },
    }


def _ignore_gone(action, *gone: str):
    """Cleanup: swallow only the not-found ``gone`` codes."""

    def call() -> None:
        try:
            action()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _role_for(ctx, iam, machine: str) -> str:
    """A Step Functions role limited to this machine's child executions."""
    role = ctx.unique_name("sim2real-sfn-cntpath-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
         "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_ignore_gone(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    scope = f"arn:aws:states:{ctx.region}:{ctx.account}"
    grants = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "states:StartExecution",
         "Resource": f"{scope}:stateMachine:{machine}"},
        {"Effect": "Allow", "Action": ["states:DescribeExecution", "states:StopExecution"],
         "Resource": [f"{scope}:execution:{machine}:*", f"{scope}:execution:{machine}/*"]},
    ]}
    iam.put_role_policy(RoleName=role, PolicyName="admit", PolicyDocument=json.dumps(grants))
    ctx.on_cleanup(_ignore_gone(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="admit"), "NoSuchEntity"))
    return arn


def _gone(sfn, arn: str) -> None:
    """DeleteStateMachine and wait for DELETING or not-found before the role is deleted."""
    sfn.delete_state_machine(stateMachineArn=arn)
    for _ in range(30):
        try:
            if sfn.describe_state_machine(stateMachineArn=arn)["status"] == "DELETING":
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        time.sleep(1.0)
    raise AssertionError("the machine was not DELETING 30 s after its delete")


def _abort(sfn, arn: str) -> None:
    if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=arn)


def _terminal(ctx, sfn, arn: str) -> dict:
    """Poll the execution to a status other than RUNNING, bounded by the check's budget."""
    left = ctx.time_left()
    until = time.monotonic() + (180.0 if left is None else max(30.0, min(180.0, left - 60.0)))
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > until:
            raise AssertionError("execution did not leave RUNNING before its deadline")
        time.sleep(2.0)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A ToleratedFailureCountPath resolving to -1 fails the execution with States.Runtime before
    any Map Run; resolving to 0 starts the Map Run, whose one void ticket then exceeds it.
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfn-cntpath-")
    role_arn = _role_for(ctx, iam, name)
    time.sleep(10)  # fixed-wait: IAM role propagation exposes no condition to poll

    machine = None
    for attempt in range(1, 11):
        try:
            machine = sfn.create_state_machine(
                name=name, definition=json.dumps(_flow()), roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 10:
                raise
            time.sleep(min(10.0, 2.0 * attempt))
    ctx.on_cleanup(_ignore_gone(lambda: _gone(sfn, machine), "StateMachineDoesNotExist"))

    started = {}
    for allowance in (0, -1):
        arn = sfn.start_execution(
            stateMachineArn=machine,
            input=json.dumps({"show": "matinee", "allowance": allowance, "tickets": _TICKETS}),
        )["executionArn"]
        ctx.on_cleanup(_ignore_gone(lambda a=arn: _abort(sfn, a), "ExecutionDoesNotExist"))
        started[allowance] = arn
    with ThreadPoolExecutor(max_workers=2) as pool:
        out = dict(zip(started, pool.map(lambda a: _terminal(ctx, sfn, a), started.values())))

    zero = out[0]
    assert (zero["status"], zero.get("error")) == ("FAILED", "States.ExceedToleratedFailureThreshold"), (
        f"an allowance of 0 should run the Map and fail on its one void ticket, got "
        f"status={zero['status']!r} error={zero.get('error')!r} cause={zero.get('cause')!r}"
    )
    zero_runs = [r for page in sfn.get_paginator("list_map_runs").paginate(
        executionArn=zero["executionArn"]) for r in page["mapRuns"]]
    assert len(zero_runs) == 1, f"an allowance of 0 should start one Map Run, got {len(zero_runs)}"
    detail = sfn.describe_map_run(mapRunArn=zero_runs[0]["mapRunArn"])
    assert (detail["status"], detail["toleratedFailureCount"], detail["itemCounts"]["failed"]) == (
        "FAILED", 0, 1), (
        f"the Map Run should be FAILED at toleratedFailureCount 0 with 1 failed item, got "
        f"status={detail['status']!r} toleratedFailureCount={detail['toleratedFailureCount']!r} "
        f"itemCounts={detail['itemCounts']!r}"
    )

    neg = out[-1]
    want = ("FAILED", "States.Runtime", _NEGATIVE_CAUSE)
    got = (neg["status"], neg.get("error"), neg.get("cause"))
    assert got == want, f"an allowance of -1 should fail the execution as {want!r}, got {got!r}"
    neg_runs = [r for page in sfn.get_paginator("list_map_runs").paginate(
        executionArn=neg["executionArn"]) for r in page["mapRuns"]]
    assert neg_runs == [], f"no Map Run may start for an allowance of -1, got {len(neg_runs)}"
    kinds = [e["type"] for page in sfn.get_paginator("get_execution_history").paginate(
        executionArn=neg["executionArn"]) for e in page["events"]]
    assert "MapRunStarted" not in kinds and kinds[-1] == "ExecutionFailed", (
        f"the history should end ExecutionFailed with no MapRunStarted: {kinds!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
