"""stop-execution-records-abort-and-truncates-state-history."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "stop-execution-records-abort-and-truncates-state-history"
GROUP = "execution"
SERVICES = ["cloudformation", "stepfunctions"]


@tags("axis:happy-path", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """StopExecution on a running Wait state ends the execution ABORTED with the caller's own error
    and cause, and the interrupted state is Entered but never Exited — so its Next transition to the
    following Succeed state never fires. A second stop on the now-terminal execution is a no-op.
    """
    sfn = ctx.client("stepfunctions")
    role_arn = _sfn_role(ctx)
    arn = _create(ctx, name=ctx.unique_name("sim2real-scn-sfnw-"), role_arn=role_arn,
                  definition=_WAIT_ASL)["stateMachineArn"]

    running = sfn.start_execution(
        stateMachineArn=arn, name=ctx.unique_name("abort-"), input=json.dumps({"taskId": "ok"})
    )["executionArn"]

    # wait for the interpreter to actually be INSIDE the Wait state; aborting before it entered would
    # grade nothing about interruption
    _poll(
        lambda: _history(ctx, running),
        lambda types: "WaitStateEntered" in types,
        description=f"{running} entered its Wait state",
    )

    sfn.stop_execution(
        executionArn=running, error="OperatorAbort", cause="stopped by the reconciliation operator"
    )
    stopped = _terminal(ctx, running)

    assert stopped["status"] == "ABORTED", (
        f"the stopped execution reached {stopped['status']!r}, expected ABORTED — an external stop is "
        f"not the same terminal state as a Fail state's FAILED"
    )
    assert stopped["error"] == "OperatorAbort", (
        f"the stopped execution reports error {stopped.get('error')!r}, but the caller supplied "
        f"'OperatorAbort'"
    )
    assert stopped["cause"] == "stopped by the reconciliation operator", (
        f"the stopped execution reports cause {stopped.get('cause')!r}, but the caller supplied its "
        f"own"
    )
    assert "output" not in stopped, (
        f"the aborted execution carries output {stopped.get('output')!r}; it never reached its Succeed "
        f"state"
    )

    types = _history(ctx, running)
    assert types == ["ExecutionStarted", "WaitStateEntered", "ExecutionAborted"], (
        f"the aborted run's history is {types!r}"
    )
    assert "WaitStateExited" not in types, (
        f"the aborted run emitted WaitStateExited: {types!r} — the wait was interrupted, so the state "
        f"was never left"
    )
    assert "SucceedStateEntered" not in types, (
        f"the aborted run reached its Succeed state anyway: {types!r} — the stop did not stop it"
    )

    # a second stop is an idempotent NO-OP, not a second abort: measured on real AWS, StopExecution on
    # an already-terminal execution returns 200 and changes nothing
    sfn.stop_execution(executionArn=running, error="SecondAbort", cause="a later, ignored attempt")
    unchanged = sfn.describe_execution(executionArn=running)
    assert unchanged["error"] == "OperatorAbort", (
        f"a second stop rewrote the error to {unchanged.get('error')!r}; the FIRST abort is the one that "
        f"ended the execution and a terminal execution's cause of death cannot be edited"
    )
    assert unchanged["stopDate"] == stopped["stopDate"], (
        f"a second stop moved stopDate from {stopped['stopDate']!r} to {unchanged['stopDate']!r}"
    )
    assert _history(ctx, running) == types, (
        f"a second stop appended to the history: {_history(ctx, running)!r} against {types!r}"
    )


#: 120 s is longer than any wait this check makes, so the Wait state cannot finish on its own and the
#: abort is the only thing that can end the execution.
_WAIT_ASL = json.dumps(
    {
        "Comment": "reconciliation task orchestration with a hold",
        "StartAt": "HoldForOperator",
        "States": {
            "HoldForOperator": {"Type": "Wait", "Seconds": 120, "Next": "TaskSucceeded"},
            "TaskSucceeded": {"Type": "Succeed"},
        },
    }
)


def _poll(probe, predicate, *, timeout_s=60.0, interval_s=2.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")

def _history(ctx, execution_arn: str) -> list[str]:
    """PAGINATED event types in order."""
    types: list[str] = []
    for page in ctx.client("stepfunctions").get_paginator("get_execution_history").paginate(
        executionArn=execution_arn, reverseOrder=False
    ):
        types.extend(e["type"] for e in page["events"])
    return types
def _terminal(ctx, execution_arn: str, *, timeout_s: float = 120.0) -> dict:
    """Poll DescribeExecution to any terminal status. Never asserts how long it took."""
    sfn = ctx.client("stepfunctions")
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = sfn.describe_execution(executionArn=execution_arn)
        if last["status"] != "RUNNING":
            return last
        time.sleep(2)
    raise AssertionError(
        f"{execution_arn} was still RUNNING after {timeout_s}s. Last describe: {last!r}"
    )

_TRUST = json.dumps(
    {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "states.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
)

_ROLE_PROPAGATION_WAIT_S = 90.0


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""
    from botocore.exceptions import ClientError

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _sfn_role(ctx) -> str:
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-scn-sfnrole-")
    arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real:managed", "Value": "true"}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    return arn


def _create(ctx, *, name: str, role_arn: str, definition: str, sm_type: str = "STANDARD") -> dict:
    """CreateStateMachine with the bounded retry a fresh IAM role needs (no pollable condition)."""
    from botocore.exceptions import ClientError

    sfn = ctx.client("stepfunctions")
    kwargs = {"name": name, "definition": definition, "roleArn": role_arn,
              "tags": [{"key": "sim2real:managed", "value": "true"}]}
    if sm_type != "STANDARD":
        kwargs["type"] = sm_type
    deadline = time.monotonic() + _ROLE_PROPAGATION_WAIT_S
    last = None
    while True:
        try:
            resp = sfn.create_state_machine(**kwargs)
            break
        except ClientError as exc:
            last = exc
            if exc.response["Error"]["Code"] != "AccessDeniedException":
                raise
            if time.monotonic() >= deadline:
                raise AssertionError(
                    f"CreateStateMachine still AccessDenied after {_ROLE_PROPAGATION_WAIT_S}s of "
                    f"role propagation: {last}"
                ) from exc
            time.sleep(3)
    arn = resp["stateMachineArn"]
    ctx.on_cleanup(_teardown(lambda: sfn.delete_state_machine(stateMachineArn=arn),
                             "StateMachineDoesNotExist"))
    return resp


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
