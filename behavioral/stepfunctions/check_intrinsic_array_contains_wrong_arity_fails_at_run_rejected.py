"""intrinsic-array-contains-wrong-arity-fails-at-run-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-array-contains-wrong-arity-fails-at-run-rejected"
GROUP = "intrinsics"
SERVICES = ["stepfunctions"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_s(ctx, reserve: float) -> float:
    left = ctx.time_left()
    return 90.0 if left is None else max(10.0, left - reserve)


def _await_gone(ctx, sfn, arns: list, reserve: float = 5.0) -> None:
    """Wait until every deleted machine is gone, so the role they use outlives them."""
    deadline = time.monotonic() + _wait_s(ctx, reserve)
    pending = list(arns)
    while pending:
        still = []
        for arn in pending:
            try:
                sfn.describe_state_machine(stateMachineArn=arn)
                still.append(arn)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
                    raise
        pending = still
        if pending and time.monotonic() > deadline:
            raise AssertionError(f"{len(pending)} state machine(s) still present after delete")
        if pending:
            time.sleep(1)


def _machine(ctx, sfn, role_arn: str, expression: str, created: list) -> str:
    """A one-Pass-state machine whose only parameter is ``expression``."""
    definition = {
        "StartAt": "Lookup",
        "States": {"Lookup": {"Type": "Pass", "Parameters": {"found.$": expression}, "End": True}},
    }
    name = ctx.unique_name("sim2real-contains-")
    for attempt in range(8):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # A new role is not assumable by the service until IAM has propagated it.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 8))
    ctx.on_cleanup(_teardown(lambda a=arn: sfn.delete_state_machine(stateMachineArn=a),
                             "StateMachineDoesNotExist"))
    created.append(arn)
    return arn


def _finish(ctx, sfn, machine_arn: str, payload: dict) -> dict:
    run_arn = sfn.start_execution(stateMachineArn=machine_arn, input=json.dumps(payload))[
        "executionArn"]
    deadline = time.monotonic() + _wait_s(ctx, 40.0)
    while True:
        desc = sfn.describe_execution(executionArn=run_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution never left RUNNING: {desc['status']!r}")
        time.sleep(1)


def _event_types(sfn, run_arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=run_arn)
    return [e["type"] for page in pages for e in page["events"]]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """States.ArrayContains takes exactly an array and a value: one or three arguments pass
    definition validation yet fail the execution with States.Runtime naming the call, while
    the two-argument form over the same input succeeds.
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")

    role = ctx.unique_name("sim2real-contains-role-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    created: list = []
    ctx.on_cleanup(lambda: _await_gone(ctx, sfn, created))

    payload = {"colours": ["red", "green", "blue"], "wanted": "green"}

    legal = "States.ArrayContains($.colours, $.wanted)"
    good = _finish(ctx, sfn, _machine(ctx, sfn, role_arn, legal, created), payload)
    assert good["status"] == "SUCCEEDED", (
        f"the two-argument call must succeed, got {good['status']!r} "
        f"error={good.get('error')!r} cause={good.get('cause')!r}"
    )
    assert json.loads(good["output"]) == {"found": True}, (
        f"'green' is in the array, so the result must be true; output was {good['output']!r}"
    )

    for expression in ("States.ArrayContains($.colours)",
                       "States.ArrayContains($.colours, $.wanted, 'blue')"):
        doc = {"StartAt": "Lookup", "States": {"Lookup": {
            "Type": "Pass", "Parameters": {"found.$": expression}, "End": True}}}
        verdict = sfn.validate_state_machine_definition(definition=json.dumps(doc))
        assert verdict["result"] == "OK", (
            f"argument count is checked at run time, so {expression!r} validates; "
            f"got {verdict['result']!r} {verdict.get('diagnostics')!r}"
        )

        bad = _finish(ctx, sfn, _machine(ctx, sfn, role_arn, expression, created), payload)
        assert bad["status"] == "FAILED", (
            f"{expression} must fail the execution, got {bad['status']!r} "
            f"output={bad.get('output')!r}"
        )
        assert bad.get("error") == "States.Runtime", (
            f"{expression} must fail with States.Runtime, got {bad.get('error')!r}"
        )
        cause = bad.get("cause") or ""
        assert expression in cause and cause.endswith(
            "Invalid arguments in States.ArrayContains"), (
            f"the cause must quote the call and name its invalid arguments, got {cause!r}"
        )
        assert bad.get("output") is None, f"a failed run has no output, got {bad.get('output')!r}"

        types = _event_types(sfn, bad["executionArn"])
        assert "PassStateEntered" in types and "PassStateExited" not in types, (
            f"the Pass state is entered but never exits; history was {types!r}"
        )
        assert types[-1] == "ExecutionFailed", f"history must end ExecutionFailed, got {types!r}"
    for arn in created:
        sfn.delete_state_machine(stateMachineArn=arn)
    _await_gone(ctx, sfn, created, reserve=30.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
