"""jsonata-contains-non-string-subject-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-contains-non-string-subject-rejected"
GROUP = "jsonata-functions"
SERVICES = ["stepfunctions"]

_DONE = {"SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED"}
_CASES = {
    "hit": ("{% $contains($states.input.text, 'World') %}", True),
    "caseDiffers": ("{% $contains($states.input.text, 'world') %}", False),
    "miss": ("{% $contains($states.input.text, 'xyz') %}", False),
    "chained": ("{% $states.input.text ~> $contains('lo, W') %}", True),
    "regex": ("{% $contains($states.input.text, /W.rld$/) %}", True),
}


def _drop(undo, *gone: str):
    """Cleanup running ``undo``; only the resource's own not-found codes count as already gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _states_role(ctx, sfn, machines: list) -> str:
    """A role only Step Functions may assume, deleted once every machine in ``machines`` is gone."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-jcontains-")
    doc = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                       "Principal": {"Service": "states.amazonaws.com"}}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(doc),
        Tags=[{"Key": "sim2real", "Value": "jsonata-contains"}],
    )["Role"]["Arn"]

    def retire() -> None:
        _await_gone(sfn, machines, 50.0)
        _drop(lambda: iam.delete_role(RoleName=name), "NoSuchEntity")()

    ctx.on_cleanup(retire)
    return arn


def _machine(ctx, sfn, role_arn: str, output, machines: list) -> str:
    """A JSONata machine whose first Pass state emits ``output``, then hands off to a second."""
    definition = {
        "QueryLanguage": "JSONata",
        "StartAt": "Test",
        "States": {
            "Test": {"Type": "Pass", "Output": output, "Next": "After"},
            "After": {"Type": "Pass", "End": True},
        },
    }
    name = ctx.unique_name("sim2real-jcontains-sm-")
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                tags=[{"key": "sim2real", "value": "jsonata-contains"}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # A just-created role can take a few seconds to become assumable.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    machines.append(arn)
    ctx.on_cleanup(lambda: _delete_machine(sfn, arn))
    return arn


def _delete_machine(sfn, arn: str) -> None:
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise


def _await_gone(sfn, arns: list, budget_s: float) -> None:
    """Poll until every machine in ``arns`` reads as not found; deletion finishes asynchronously."""
    deadline = time.monotonic() + budget_s
    pending = list(arns)
    while pending:
        for arn in list(pending):
            try:
                sfn.describe_state_machine(stateMachineArn=arn)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
                    raise
                pending.remove(arn)
        if not pending:
            return
        if time.monotonic() > deadline:
            raise AssertionError(
                f"{len(pending)} state machine(s) still present {budget_s:.0f}s after delete"
            )
        time.sleep(2)


def _retire(ctx, sfn, machines: list) -> None:
    """Delete this check's machines and wait for them to go, while the check's budget allows."""
    for arn in machines:
        _delete_machine(sfn, arn)
    left = ctx.time_left()
    _await_gone(sfn, machines, 180.0 if left is None else max(10.0, min(240.0, left - 70.0)))


def _finish(ctx, sfn, sm_arn: str, payload: dict) -> dict:
    """Start one execution and poll it to a terminal status."""
    started = sfn.start_execution(stateMachineArn=sm_arn, input=json.dumps(payload))
    exec_arn = started["executionArn"]
    ctx.on_cleanup(
        _drop(lambda: sfn.stop_execution(executionArn=exec_arn), "ExecutionDoesNotExist")
    )
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(10.0, min(90.0, left - 30.0)))
    while True:
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] in _DONE:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still {desc['status']!r} at the deadline")
        time.sleep(1)


def _entered(sfn, exec_arn: str) -> list:
    names = []
    for page in sfn.get_paginator("get_execution_history").paginate(executionArn=exec_arn):
        for ev in page["events"]:
            det = ev.get("stateEnteredEventDetails")
            if det:
                names.append(det["name"])
    return names


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """JSONata $contains is case-sensitive over a string subject, by string or regex pattern, and
    fails the state with States.QueryEvaluationError when its subject is a number.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    sfn = ctx.client("stepfunctions")
    machines: list = []
    role_arn = _states_role(ctx, sfn, machines)

    good_arn = _machine(ctx, sfn, role_arn, {k: expr for k, (expr, _) in _CASES.items()}, machines)
    good = _finish(ctx, sfn, good_arn, {"text": "Hello, World", "count": 123})
    assert good["status"] == "SUCCEEDED", (
        f"every string-subject $contains must evaluate, got {good['status']!r} "
        f"error={good.get('error')!r} cause={good.get('cause')!r}"
    )
    out = json.loads(good["output"])
    want = {k: result for k, (_, result) in _CASES.items()}
    assert out == want, f"$contains results were {out!r}, expected {want!r}"

    expr = "$contains($states.input.count, '1')"
    bad_arn = _machine(ctx, sfn, role_arn, {"r": "{% " + expr + " %}"}, machines)
    bad = _finish(ctx, sfn, bad_arn, {"text": "Hello, World", "count": 123})
    assert bad["status"] == "FAILED", (
        f"$contains over a number must fail the execution, got {bad['status']!r} "
        f"output={bad.get('output')!r}"
    )
    got = (bad.get("error"), bad.get("cause"))
    cause = (
        "An error occurred while executing the state 'Test' (entered at the event id #2). "
        f"The JSONata expression '{expr}' specified for the field 'Output/r' threw an error "
        'during evaluation. T0410: Argument 1 of function "contains" does not match function '
        "signature"
    )
    assert got == ("States.QueryEvaluationError", cause), f"refusal was {got!r}"
    assert bad.get("output") is None, f"the failed execution produced output {bad.get('output')!r}"
    entered = _entered(sfn, bad["executionArn"])
    assert entered == ["Test"], f"states entered were {entered!r}, expected only the failing one"

    _retire(ctx, sfn, machines)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
