"""execution-history-omits-exited-event-for-fail-state."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "execution-history-omits-exited-event-for-fail-state"
GROUP = "execution"
SERVICES = ["cloudformation", "stepfunctions"]


@tags("axis:happy-path", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetExecutionHistory emits Entered/Exited event pairs for every state a run leaves normally, but only Entered for a Fail state, since control never leaves it alive. Only event types are asserted, not ids, timestamps or durations.

    Reference: https://docs.aws.amazon.com/step-functions/latest/apireference/API_GetExecutionHistory.html
    """
    sfn = ctx.client("stepfunctions")
    role_arn = _sfn_role(ctx)
    arn = _create(ctx, name=ctx.unique_name("sim2real-scn-sfn-"), role_arn=role_arn,
                  definition=_ASL)["stateMachineArn"]

    good = sfn.start_execution(
        stateMachineArn=arn, name=ctx.unique_name("ok-"), input=json.dumps({"taskId": "ok"})
    )["executionArn"]
    bad = sfn.start_execution(
        stateMachineArn=arn, name=ctx.unique_name("no-"), input=json.dumps({"taskId": "reject-me"})
    )["executionArn"]
    assert _terminal(ctx, good)["status"] == "SUCCEEDED", "the matching input did not SUCCEED"
    assert _terminal(ctx, bad)["status"] == "FAILED", "the non-matching input did not FAIL"

    ok_types = _history(ctx, good)
    assert ok_types == [
        "ExecutionStarted",
        "PassStateEntered",
        "PassStateExited",
        "ChoiceStateEntered",
        "ChoiceStateExited",
        "SucceedStateEntered",
        "SucceedStateExited",
        "ExecutionSucceeded",
    ], f"the succeeding run's history is {ok_types!r}"

    no_types = _history(ctx, bad)
    assert no_types == [
        "ExecutionStarted",
        "PassStateEntered",
        "PassStateExited",
        "ChoiceStateEntered",
        "ChoiceStateExited",
        "FailStateEntered",
        "ExecutionFailed",
    ], f"the failing run's history is {no_types!r}"

    # the claim, stated once more as a difference rather than as two literals
    assert "FailStateExited" not in no_types, (
        f"the failing run emitted FailStateExited: {no_types!r} — control never leaves a Fail state, "
        f"so there is no exit to report"
    )
    assert ok_types.count("SucceedStateEntered") == ok_types.count("SucceedStateExited") == 1, (
        f"the succeeding run's Succeed state is not a matched Entered/Exited pair: {ok_types!r}"
    )


_ASL = json.dumps(
    {
        "Comment": "reconciliation task orchestration",
        "StartAt": "Normalize",
        "States": {
            "Normalize": {
                "Type": "Pass",
                "Parameters": {"taskId.$": "$.taskId", "status": "NORMALIZED"},
                "ResultPath": "$.detail",
                "Next": "CheckResult",
            },
            "CheckResult": {
                "Type": "Choice",
                "Choices": [
                    {"Variable": "$.taskId", "StringEquals": "ok", "Next": "TaskSucceeded"}
                ],
                "Default": "TaskFailed",
            },
            "TaskSucceeded": {"Type": "Succeed"},
            "TaskFailed": {
                "Type": "Fail",
                "Error": "TaskProcessingFailed",
                "Cause": "task processing did not complete successfully",
            },
        },
    }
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
    """Run ``undo()``; only the resource's own not-found codes mean it is already gone."""
    from botocore.exceptions import ClientError

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _history(ctx, execution_arn: str) -> list[str]:
    """PAGINATED event types in order. The history of a longer run spans pages."""
    types: list[str] = []
    for page in ctx.client("stepfunctions").get_paginator("get_execution_history").paginate(
        executionArn=execution_arn, reverseOrder=False
    ):
        types.extend(e["type"] for e in page["events"])
    return types


def _terminal(ctx, execution_arn: str, *, timeout_s: float = 120.0) -> dict:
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
    ctx.on_cleanup(_teardown(lambda: sfn.delete_state_machine(stateMachineArn=arn)))
    return resp


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
