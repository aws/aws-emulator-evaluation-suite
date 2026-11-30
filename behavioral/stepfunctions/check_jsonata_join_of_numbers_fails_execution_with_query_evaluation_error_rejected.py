"""jsonata-join-of-numbers-fails-execution-with-query-evaluation-error-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-join-of-numbers-fails-execution-with-query-evaluation-error-rejected"
GROUP = "jsonata_functions"
SERVICES = ["stepfunctions"]

_ASSUME = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})

_EXPR = "$join($states.input.parts, '/')"
_CAUSE = (
    "An error occurred while executing the state 'Joined' (entered at the event id #2). "
    f"The JSONata expression '{_EXPR}' specified for the field 'Output/text' threw an error "
    'during evaluation. T0412: Argument 1 of function "join" must be an array of "strings"'
)

_DEFINITION = {
    "QueryLanguage": "JSONata",
    "StartAt": "Joined",
    "States": {"Joined": {"Type": "Pass", "Output": {"text": "{% " + _EXPR + " %}"}, "End": True}},
}


def _gone_ok(undo, *missing: str):
    """Wrap ``undo`` so only the resource's own not-found codes are swallowed."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return call


def _wait_seconds(ctx, want: float) -> float:
    """``want`` seconds, shortened to what the check has left but never below a floor."""
    left = ctx.time_left()
    if left is None:
        return want
    return max(5.0, min(want, left - 20.0))


_UUID = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _machine(ctx) -> str:
    """A STANDARD JSONata machine whose only state joins the input's ``parts`` array."""
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    role = ctx.unique_name("sim2real-join-role-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_ASSUME, Description="sim2real join machine role",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    name = ctx.unique_name("sim2real-join-")
    attempts = 0
    while True:
        attempts += 1
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(_DEFINITION), roleArn=role_arn, type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # a freshly created role may not yet be assumable by the service
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempts >= 10:
                raise
            time.sleep(min(2.0 * attempts, 10.0))
    assert arn == f"arn:aws:states:{ctx.region}:{ctx.account}:stateMachine:{name}", (
        f"the state machine ARN does not name stateMachine:{name} in this account and Region"
    )
    ctx.on_cleanup(_gone_ok(lambda: sfn.delete_state_machine(stateMachineArn=arn),
                            "StateMachineDoesNotExist"))
    return arn


def _run_to_end(ctx, sm_arn: str, payload: dict) -> tuple[str, dict]:
    """Start an execution and poll DescribeExecution until it leaves RUNNING."""
    sfn = ctx.client("stepfunctions")
    exec_arn = sfn.start_execution(stateMachineArn=sm_arn, input=json.dumps(payload))["executionArn"]
    machine = sm_arn.rsplit(":", 1)[-1]
    shape = re.escape(f"arn:aws:states:{ctx.region}:{ctx.account}:execution:{machine}:") + _UUID
    assert re.fullmatch(shape, exec_arn), (
        f"the execution ARN is not execution:{machine}:<uuid> in this account and Region"
    )
    deadline = time.monotonic() + _wait_seconds(ctx, 120.0)
    while True:
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] != "RUNNING":
            return exec_arn, desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING after the wait; last status {desc['status']!r}")
        time.sleep(1.0)


def _history(sfn, exec_arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=exec_arn)
    return [ev for page in pages for ev in page["events"]]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """JSONata $join over an array of numbers fails the execution with States.QueryEvaluationError,
    while the same state joins an array of strings with the separator.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    sfn = ctx.client("stepfunctions")
    sm_arn = _machine(ctx)

    words = ["north", "east", "south"]
    _, ok = _run_to_end(ctx, sm_arn, {"parts": words})
    assert ok["status"] == "SUCCEEDED", (
        f"joining strings must succeed, got {ok['status']!r} error={ok.get('error')!r} "
        f"cause={ok.get('cause')!r}"
    )
    want = "/".join(words)
    assert json.loads(ok["output"]) == {"text": want}, (
        f"expected output {{'text': {want!r}}}, got {ok['output']!r}"
    )

    bad_arn, bad = _run_to_end(ctx, sm_arn, {"parts": [3, 1, 4]})
    assert bad["status"] == "FAILED", (
        f"joining numbers must fail the execution, got {bad['status']!r} output={bad.get('output')!r}"
    )
    got = (bad.get("error"), bad.get("cause"))
    assert got == ("States.QueryEvaluationError", _CAUSE), (
        f"expected ('States.QueryEvaluationError', {_CAUSE!r}), got {got!r}"
    )

    events = _history(sfn, bad_arn)
    kinds = [ev["type"] for ev in events]
    assert "PassStateExited" not in kinds, f"the failing Pass state must not exit, history {kinds!r}"
    assert "ExecutionSucceeded" not in kinds, f"the execution must not succeed, history {kinds!r}"
    failed = [ev for ev in events if ev["type"] == "ExecutionFailed"]
    assert len(failed) == 1, f"expected one ExecutionFailed event, history {kinds!r}"
    detail = failed[0]["executionFailedEventDetails"]
    assert detail.get("error") == "States.QueryEvaluationError", (
        f"ExecutionFailed names error {detail.get('error')!r}, expected States.QueryEvaluationError"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
