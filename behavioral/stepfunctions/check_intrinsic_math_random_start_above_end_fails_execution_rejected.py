"""intrinsic-math-random-start-above-end-fails-execution-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-math-random-start-above-end-fails-execution-rejected"
GROUP = "intrinsics"
SERVICES = ["stepfunctions"]

_STATE = "Draw"
_CALL = "States.MathRandom($.low, $.high)"
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_LABEL = [{"key": "sim2real", "value": CHECK}]


def _wait_budget(ctx, cap_s: float) -> float:
    """Seconds a wait may last: ``cap_s``, or less when the runner has less left."""
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 10.0))


def _gone_or_raise(undo, *absent: str):
    """A teardown whose delete raises unless the error names the resource as absent."""
    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise
    return go


def _drop_machine(ctx, sfn, arn: str) -> None:
    """Stop anything still running, delete the machine, and wait until it reads as deleting or gone."""
    for page in sfn.get_paginator("list_executions").paginate(
            stateMachineArn=arn, statusFilter="RUNNING"):
        for run in page["executions"]:
            sfn.stop_execution(executionArn=run["executionArn"])
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + _wait_budget(ctx, 60.0)
    while time.monotonic() < deadline:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn).get("status")
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if status == "DELETING":
            return
        time.sleep(1)
    raise AssertionError("the deleted state machine still reads as active after the teardown wait")


def _machine(ctx, sfn, iam) -> str:
    """A STANDARD machine whose single Pass state evaluates States.MathRandom on its input."""
    role = ctx.unique_name("sim2real-sfn-rand-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone_or_raise(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    definition = json.dumps({
        "StartAt": _STATE,
        "States": {_STATE: {"Type": "Pass", "Parameters": {"pick.$": _CALL}, "End": True}},
    })
    name = ctx.unique_name("sim2real-sfn-rand-")
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(name=name, definition=definition, roleArn=role_arn,
                                           type="STANDARD", tags=_LABEL)["stateMachineArn"]
            break
        except ClientError as exc:
            # A new role takes a few seconds before Step Functions may assume it.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_gone_or_raise(lambda: _drop_machine(ctx, sfn, arn), "StateMachineDoesNotExist"))
    return arn


def _finish(ctx, sfn, machine: str, document: dict) -> dict:
    """Start one execution with ``document`` and poll DescribeExecution until it stops running."""
    run_arn = sfn.start_execution(stateMachineArn=machine, input=json.dumps(document))["executionArn"]
    deadline = time.monotonic() + _wait_budget(ctx, 90.0)
    while True:
        desc = sfn.describe_execution(executionArn=run_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution of {document!r} still RUNNING after the wait")
        time.sleep(1)


def _history(sfn, run_arn: str) -> list:
    """Every history event of the execution, oldest first."""
    events: list = []
    for page in sfn.get_paginator("get_execution_history").paginate(executionArn=run_arn):
        events.extend(page["events"])
    return events


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """States.MathRandom with a start above its end fails the execution with States.Runtime
    and leaves the Pass state unexited, while the one-integer range from 4 to 5 returns 4.
    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    sfn = ctx.client("stepfunctions")
    machine = _machine(ctx, sfn, ctx.client("iam"))

    for document, want in [({'low': 4, 'high': 5}, 4)]:
        ok = _finish(ctx, sfn, machine, document)
        assert ok["status"] == "SUCCEEDED", (
            f"{document!r} must succeed, got {ok['status']!r} error={ok.get('error')!r} "
            f"cause={ok.get('cause')!r}")
        assert json.loads(ok["output"]) == {"pick": want}, (
            f"{_CALL} on {document!r} must give {want!r}, got {ok.get('output')!r}")

    for document in [{'low': 9, 'high': 2}]:
        bad = _finish(ctx, sfn, machine, document)
        assert bad["status"] == "FAILED", (
            f"{document!r} must fail the execution, got {bad['status']!r} "
            f"output={bad.get('output')!r}")
        events = _history(sfn, bad["executionArn"])
        entered = [e["id"] for e in events if e["type"] == "PassStateEntered"]
        assert len(entered) == 1, f"the Pass state must be entered once, entered at ids {entered!r}"
        cause = (f"An error occurred while executing the state '{_STATE}' (entered at the event "
                 f"id #{entered[0]}). There was an error while evaluating the intrinsic function: "
                 f"{_CALL}. Invalid arguments in States.MathRandom")
        assert (bad.get("error"), bad.get("cause")) == ("States.Runtime", cause), (
            f"{document!r}: expected ('States.Runtime', {cause!r}), "
            f"got {(bad.get('error'), bad.get('cause'))!r}")
        assert bad.get("output") is None, f"the failed execution has output {bad.get('output')!r}"
        kinds = [e["type"] for e in events]
        assert "PassStateExited" not in kinds, f"the Pass state exited despite the failure: {kinds!r}"
        assert kinds[-1] == "ExecutionFailed", f"history ends with {kinds[-1]!r}, not ExecutionFailed"

    document, want = ({'low': -6, 'high': -5}, -6)
    again = _finish(ctx, sfn, machine, document)
    assert again["status"] == "SUCCEEDED" and json.loads(again["output"]) == {"pick": want}, (
        f"after the refusal {document!r} must give {want!r}, got {again['status']!r} "
        f"{again.get('output')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
