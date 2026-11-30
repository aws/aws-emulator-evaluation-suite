"""parallel-output-over-quota-fails-execution-past-its-named-catch."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "parallel-output-over-quota-fails-execution-past-its-named-catch"
GROUP = "error_handling"
SERVICES = ["stepfunctions"]

_LIMIT_ERROR = "States.DataLimitExceeded"
# Past the 256 KiB state payload quota alone, and half of it: two halves exceed it together.
_OVER = 300_000
_HALF = 150_000


def _teardown(undo, *not_found: str):
    """Wrap ``undo`` so that only the named not-found codes are swallowed."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget(ctx, cap: float, floor: float = 15.0) -> float:
    left = ctx.time_left()
    return cap if left is None else max(floor, min(cap, left - 30.0))


def _sized(selector: str, fill: str, small: object, *, overflows: bool) -> dict:
    """A branch returning an oversized (when ``overflows``), a half-quota or a small literal."""
    over = {"pad": fill * _OVER} if overflows else small
    return {
        "StartAt": selector,
        "States": {
            selector: {
                "Type": "Choice",
                "Choices": [
                    {"Variable": "$.size", "StringEquals": "over", "Next": f"{selector}Over"},
                    {"Variable": "$.size", "StringEquals": "half", "Next": f"{selector}Half"},
                ],
                "Default": f"{selector}Small",
            },
            f"{selector}Over": {"Type": "Pass", "Result": over, "End": True},
            f"{selector}Half": {"Type": "Pass", "Result": {"pad": fill * _HALF}, "End": True},
            f"{selector}Small": {"Type": "Pass", "Result": small, "End": True},
        },
    }


_DEFINITION = {
    "StartAt": "Fan",
    "States": {
        "Fan": {
            "Type": "Parallel",
            # Only the first branch goes over alone; "half" sizes both so only their sum is over.
            "Branches": [_sized("Left", "q", {"pad": "q"}, overflows=True),
                         _sized("Right", "w", "right", overflows=False)],
            "ResultPath": "$.fan",
            "Catch": [{"ErrorEquals": [_LIMIT_ERROR], "ResultPath": "$.limit", "Next": "Handler"}],
            "Next": "Done",
        },
        "Handler": {"Type": "Pass", "Parameters": {"handled.$": "$.limit.Error"}, "End": True},
        "Done": {"Type": "Pass", "Parameters": {"fan.$": "$.fan"}, "End": True},
    },
}


def _role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfnquota-")
    trust = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    })
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=trust,
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _remove(sfn, arn: str, budget_s: float) -> None:
    """Delete ``arn`` and read until it is gone, keeping its role alive meanwhile."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine still described {budget_s:.0f}s after deletion")
        time.sleep(2.0)


def _create(ctx, sfn, role_arn: str) -> str:
    name = ctx.unique_name("sim2real-sfnquota-")
    pause = 2.0
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(_DEFINITION), roleArn=role_arn,
                type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            # The role's trust is refused until it propagates; nothing else is retried.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 1.5, 10.0)
            continue
        ctx.on_cleanup(lambda a=arn: _remove(sfn, a, _budget(ctx, 90.0)))
        return arn
    raise AssertionError("unreachable")


def _execute(ctx, sfn, machine: str, size: str) -> tuple[dict, list[dict]]:
    arn = sfn.start_execution(stateMachineArn=machine,
                              input=json.dumps({"size": size}))["executionArn"]
    ctx.on_cleanup(_teardown(lambda: sfn.stop_execution(executionArn=arn), "ExecutionDoesNotExist"))
    limit = _budget(ctx, 120.0)
    deadline = time.monotonic() + limit
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] != "RUNNING":
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING after {limit:.0f}s")
        time.sleep(1.0)
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=arn)
    return desc, [e for page in pages for e in page["events"]]


def _entered(events: list[dict]) -> list[str]:
    return [e["stateEnteredEventDetails"]["name"] for e in events if "stateEnteredEventDetails" in e]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A state output over the payload quota, in a Parallel branch or as the Parallel's combined
    array, fails the execution with States.DataLimitExceeded without entering the handler of a
    Catch on the Parallel that names that error; outputs under the quota complete.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/service-quotas.html
    """
    sfn = ctx.client("stepfunctions")
    machine = _create(ctx, sfn, _role(ctx))

    ok, ok_events = _execute(ctx, sfn, machine, "small")
    assert ok["status"] == "SUCCEEDED", (
        f"branch outputs under the quota must complete; got {ok['status']!r} error={ok.get('error')!r}"
    )
    assert json.loads(ok["output"]) == {"fan": [{"pad": "q"}, "right"]}, (
        f"the Parallel must emit each branch's output in branch order; got {ok['output'][:200]!r}"
    )
    assert "Handler" not in _entered(ok_events), "the catch handler ran for a successful Parallel"

    for size, raised_in in (("over", "a branch state"), ("half", "the Parallel's combined output")):
        failed, events = _execute(ctx, sfn, machine, size)
        assert (failed["status"], failed.get("error")) == ("FAILED", _LIMIT_ERROR), (
            f"an output over the quota from {raised_in} must fail the execution with "
            f"{_LIMIT_ERROR}; got {failed['status']!r} error={failed.get('error')!r}"
        )
        entered = _entered(events)
        assert "Handler" not in entered and "Done" not in entered, (
            f"no state may run after {raised_in} overflows; entered {entered!r}"
        )
        last = events[-1]
        assert (last["type"], last["executionFailedEventDetails"]["error"]) == (
            "ExecutionFailed", _LIMIT_ERROR
        ), f"history must end in ExecutionFailed with {_LIMIT_ERROR}; last event {last['type']!r}"
    _remove(sfn, machine, _budget(ctx, 240.0, floor=60.0))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
