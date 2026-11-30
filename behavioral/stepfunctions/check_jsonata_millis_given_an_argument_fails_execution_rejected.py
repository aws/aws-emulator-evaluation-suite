"""jsonata-millis-given-an-argument-fails-execution-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-millis-given-an-argument-fails-execution-rejected"
GROUP = "jsonata-functions"
SERVICES = ["stepfunctions"]

_ROUTE = "Route"
_CLOCK = "ReadClock"
_MISUSE = "ReadClockWithArgument"
_ASSUME = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "states.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}
_ASL = {
    "QueryLanguage": "JSONata",
    "StartAt": _ROUTE,
    "States": {
        _ROUTE: {
            "Type": "Choice",
            "Choices": [{"Condition": "{% $exists($states.input.arg) %}", "Next": _MISUSE}],
            "Default": _CLOCK,
        },
        _CLOCK: {
            "Type": "Pass",
            "Output": {"now": "{% $millis() %}", "stable": "{% $millis() = $millis() %}"},
            "End": True,
        },
        _MISUSE: {
            "Type": "Pass",
            "Output": {"now": "{% $millis($states.input.arg) %}"},
            "End": True,
        },
    },
}
_DONE = ("SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED")


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _tolerating(gone: str, delete):
    """A cleanup that treats only ``gone`` as already deleted and raises on anything else."""

    def _go() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != gone:
                raise

    return _go


def _retire(sfn, arn: str, ctx) -> None:
    """Delete a machine with no running execution and wait until it is gone or DELETING."""
    # The execution list can trail DescribeExecution, so wait for it to show none running.
    settle = time.monotonic() + 20
    while True:
        live = sfn.list_executions(stateMachineArn=arn, statusFilter="RUNNING")["executions"]
        if not live:
            break
        if time.monotonic() > settle:
            raise AssertionError(f"{len(live)} execution(s) still listed RUNNING at teardown")
        time.sleep(2)
    sfn.delete_state_machine(stateMachineArn=arn)
    stop_at = time.monotonic() + max(10.0, min(30.0, _time_left(ctx) - 10))
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
                raise
            return
        # Nothing assumes the role of a DELETING machine once its executions have ended.
        if status == "DELETING":
            return
        if time.monotonic() > stop_at:
            raise AssertionError(f"after its delete the machine is still {status!r}")
        time.sleep(2)


def _create(sfn, name: str, role_arn: str) -> str:
    """CreateStateMachine, backing off while IAM has not yet propagated the fresh role."""
    pause = 2.0
    for attempt in range(1, 11):
        try:
            resp = sfn.create_state_machine(
                name=name,
                definition=json.dumps(_ASL),
                roleArn=role_arn,
                type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )
            return resp["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 10:
                raise
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)
    raise AssertionError("role never became assumable")


def _execute(ctx, sfn, machine: str, body: dict) -> dict:
    """StartExecution with ``body``; poll DescribeExecution to a terminal status."""
    arn = sfn.start_execution(stateMachineArn=machine, input=json.dumps(body))["executionArn"]
    give_up = time.monotonic() + max(15.0, _time_left(ctx) - 30)
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] in _DONE:
            return desc
        if time.monotonic() > give_up:
            raise AssertionError(f"execution never finished; last status {desc['status']!r}")
        time.sleep(1)


@tags(
    "axis:rejection",
    "cap:c3",
    "cap:c7",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """JSONata $millis() returns the evaluation's epoch milliseconds, the same value twice in one
    expression, while $millis given an argument fails the execution with States.QueryEvaluationError.
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    role = ctx.unique_name("sim2real-millis-")

    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(_ASSUME),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_tolerating("NoSuchEntity", lambda: iam.delete_role(RoleName=role)))

    machine = _create(sfn, ctx.unique_name("sim2real-millis-"), role_arn)
    ctx.on_cleanup(lambda m=machine: _retire(sfn, m, ctx))

    clock = _execute(ctx, sfn, machine, {})
    assert clock["status"] == "SUCCEEDED", (
        f"$millis() ended {clock['status']!r}, error={clock.get('error')!r} "
        f"cause={clock.get('cause')!r}"
    )
    got = json.loads(clock["output"])
    now = got.get("now")
    assert isinstance(now, int) and not isinstance(now, bool), f"$millis() gave {now!r}"
    lo = int(clock["startDate"].timestamp() * 1000) - 5000
    hi = int(clock["stopDate"].timestamp() * 1000) + 5000
    assert lo <= now <= hi, f"$millis() {now} is outside the execution's window [{lo}, {hi}]"
    assert got.get("stable") is True, f"$millis() = $millis() in one expression gave {got!r}"

    misuse = _execute(ctx, sfn, machine, {"arg": "now"})
    assert misuse["status"] == "FAILED", (
        f"$millis with an argument ended {misuse['status']!r}, output={misuse.get('output')!r}"
    )
    assert misuse.get("error") == "States.QueryEvaluationError", (
        f"$millis with an argument failed with {misuse.get('error')!r}"
    )
    assert "output" not in misuse, f"the failed execution has output {misuse.get('output')!r}"

    history = sfn.get_execution_history(executionArn=misuse["executionArn"], maxResults=100)
    events = history["events"]
    types = [e["type"] for e in events]
    evals = [e["evaluationFailedEventDetails"] for e in events if e["type"] == "EvaluationFailed"]
    assert len(evals) == 1, f"one EvaluationFailed event expected; history {types!r}"
    where = (evals[0].get("state"), evals[0].get("location"), evals[0].get("error"))
    assert where == (_MISUSE, "Output/now", "States.QueryEvaluationError"), (
        f"EvaluationFailed names {where!r}"
    )
    entered = [e["stateEnteredEventDetails"]["name"] for e in events if e["type"] == "PassStateEntered"]
    assert entered == [_MISUSE], f"the routed execution entered Pass states {entered!r}"
    assert "PassStateExited" not in types, f"the failing state still exited: {types!r}"
    assert types[-1] == "ExecutionFailed", f"history ends with {types[-1]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
