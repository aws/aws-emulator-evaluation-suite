"""intrinsic-base64-decode-skips-characters-outside-the-alphabet."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-base64-decode-skips-characters-outside-the-alphabet"
GROUP = "intrinsics"
SERVICES = ["stepfunctions"]

_STATE = "Decode"
_CALL = {f"{k}.$": f"States.Base64Decode($.{k})" for k in ("plain", "star", "crlf", "space")}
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
    """A STANDARD machine whose single Pass state evaluates ``_CALL`` per input field."""
    role = ctx.unique_name("sim2real-sfn-b64-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone_or_raise(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    definition = json.dumps({
        "StartAt": _STATE,
        "States": {_STATE: {"Type": "Pass", "Parameters": _CALL, "End": True}},
    })
    name = ctx.unique_name("sim2real-sfn-b64-")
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


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """States.Base64Decode decodes as MIME Base64: a character outside the alphabet, a line break
    or a space inside the text is skipped, so each variant decodes to the same plain text.
    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    sfn = ctx.client("stepfunctions")
    machine = _machine(ctx, sfn, ctx.client("iam"))

    for document, want in [({'plain': 'U3RlcA==', 'star': 'U3R*lcA==', 'crlf': 'U3Rl\r\ncA==', 'space': 'U3Rl cA=='}, {'plain': 'Step', 'star': 'Step', 'crlf': 'Step', 'space': 'Step'}), ({'plain': 'c3RhdGVz', 'star': 'c3Rh*dGVz', 'crlf': 'c3Rh\r\ndGVz', 'space': 'c3Rh dGVz'}, {'plain': 'states', 'star': 'states', 'crlf': 'states', 'space': 'states'})]:
        done = _finish(ctx, sfn, machine, document)
        assert done["status"] == "SUCCEEDED", (
            f"{document!r} must succeed, got {done['status']!r} error={done.get('error')!r} "
            f"cause={done.get('cause')!r}")
        got = json.loads(done["output"])
        assert got == want, f"input {document!r} must give {want!r}, got {got!r}"
        kinds = [e["type"] for e in _history(sfn, done["executionArn"])]
        assert kinds.count("PassStateExited") == 1 and kinds[-1] == "ExecutionSucceeded", (
            f"the Pass state must exit once and the execution succeed, history {kinds!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
