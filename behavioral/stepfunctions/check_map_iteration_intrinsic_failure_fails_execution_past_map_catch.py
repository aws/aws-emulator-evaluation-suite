"""map-iteration-intrinsic-failure-fails-execution-past-map-catch."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "map-iteration-intrinsic-failure-fails-execution-past-map-catch"
GROUP = "error_handling"
SERVICES = ["stepfunctions"]

_INTRINSIC = "States.IntrinsicFailure"
_HALT = "RowHalted"
_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget(ctx, floor_s: float = 30.0) -> float:
    left = ctx.time_left()
    return max(floor_s, (left if left is not None else 240.0) - 30.0)


def _decode_map() -> str:
    """An inline Map that decodes each row's ``raw`` text with States.StringToJson, unless the
    row asks to halt, in which case the iteration reaches a Fail state instead."""
    mapper = {
        "Type": "Map",
        "ItemsPath": "$.rows",
        "MaxConcurrency": 1,
        "ItemProcessor": {
            "ProcessorConfig": {"Mode": "INLINE"},
            "StartAt": "Route",
            "States": {
                "Route": {
                    "Type": "Choice",
                    "Choices": [{"Variable": "$.halt", "IsPresent": True, "Next": "Halt"}],
                    "Default": "Decode",
                },
                "Halt": {"Type": "Fail", "Error": _HALT, "Cause": "row asked to halt"},
                "Decode": {
                    "Type": "Pass",
                    "Parameters": {"parsed.$": "States.StringToJson($.raw)"},
                    "OutputPath": "$.parsed",
                    "End": True,
                },
            },
        },
        "ResultPath": "$.decoded",
        "Catch": [
            {"ErrorEquals": [_INTRINSIC], "ResultPath": "$.fault", "Next": "Recovered"},
            {"ErrorEquals": ["States.ALL"], "ResultPath": "$.fault", "Next": "Recovered"},
        ],
        "Next": "Completed",
    }
    return json.dumps({
        "StartAt": "DecodeRows",
        "States": {
            "DecodeRows": mapper,
            "Completed": {
                "Type": "Pass",
                "Parameters": {"route": "completed", "decoded.$": "$.decoded"},
                "End": True,
            },
            "Recovered": {
                "Type": "Pass",
                "Parameters": {"route": "recovered", "error.$": "$.fault.Error"},
                "End": True,
            },
        },
    })


def _drop_machine(sfn, arn: str, budget_s: float) -> None:
    """Delete the machine; wait until it is gone, or deleting with nothing left running."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn).get("status")
            live = sfn.list_executions(stateMachineArn=arn, statusFilter="RUNNING")["executions"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if status == "DELETING" and not live:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine not deleting after {budget_s:.0f}s: {status!r}")
        time.sleep(2.0)


def _machine(ctx, sfn, role_arn: str, definition: str, label: str) -> str:
    """Create a STANDARD machine, retrying while the new role's trust propagates."""
    name = ctx.unique_name(f"sim2real-sfn-intr-{label}-")
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=definition, roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2.0 * (attempt + 1), 8.0))  # poll-interval: IAM trust propagation backoff
            continue
        ctx.on_cleanup(lambda a=arn: _drop_machine(sfn, a, max(20.0, (ctx.time_left() or 60.0) - 5.0)))
        return arn
    raise AssertionError("unreachable")


def _run_to_end(ctx, sfn, sm_arn: str, payload: dict) -> tuple[str, dict]:
    arn = sfn.start_execution(stateMachineArn=sm_arn, input=json.dumps(payload))["executionArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: sfn.stop_execution(executionArn=a)
                             if sfn.describe_execution(executionArn=a)["status"] == "RUNNING"
                             else None, "ExecutionDoesNotExist"))
    deadline = time.monotonic() + _budget(ctx)
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] != "RUNNING":
            return arn, desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING with input {payload!r}")
        time.sleep(1.0)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An intrinsic function that fails inside a Map iteration fails the execution with
    States.Runtime, past Map catchers naming States.IntrinsicFailure and States.ALL alike.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")

    role_name = ctx.unique_name("sim2real-sfn-intr-")
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    sm = _machine(ctx, sfn, role_arn, _decode_map(), "m")

    # Legal neighbour: every row is valid JSON text, so each iteration decodes it.
    _, ok = _run_to_end(ctx, sfn, sm, {"rows": [{"raw": json.dumps({"n": 3})},
                                                {"raw": json.dumps({"n": 5, "tag": "x"})}]})
    assert ok["status"] == "SUCCEEDED", (
        f"well-formed rows ended {ok['status']!r}: {ok.get('error')!r} {ok.get('cause')!r}")
    ok_out = json.loads(ok["output"])
    assert ok_out == {"route": "completed", "decoded": [{"n": 3}, {"n": 5, "tag": "x"}]}, (
        f"decoded rows were {ok_out!r}")

    # The same catchers are live: an iteration's own Fail error is caught by States.ALL.
    _, halted = _run_to_end(ctx, sfn, sm, {"rows": [{"raw": "{}"}, {"raw": "{}", "halt": 1}]})
    assert halted["status"] == "SUCCEEDED", (
        f"a Fail inside the iteration must be caught; got {halted['status']!r} "
        f"{halted.get('error')!r}")
    halted_out = json.loads(halted["output"])
    assert halted_out == {"route": "recovered", "error": _HALT}, (
        f"caught Fail produced {halted_out!r}")

    # The subject: one row is not JSON text, so its intrinsic call fails the execution.
    bad_arn, bad = _run_to_end(ctx, sfn, sm, {"rows": [{"raw": "{}"}, {"raw": "{unterminated"}]})
    assert (bad["status"], bad.get("error")) == ("FAILED", "States.Runtime"), (
        f"a failed intrinsic must fail the execution with States.Runtime; got "
        f"{bad['status']!r} {bad.get('error')!r}")
    assert "output" not in bad, f"failed execution still produced output {bad.get('output')!r}"
    kinds = []
    for page in sfn.get_paginator("get_execution_history").paginate(executionArn=bad_arn):
        kinds.extend(e["type"] for e in page["events"])
    assert kinds[-1] == "ExecutionFailed", f"history did not end in ExecutionFailed: {kinds!r}"
    entered = [e["stateEnteredEventDetails"]["name"] for page in
               sfn.get_paginator("get_execution_history").paginate(executionArn=bad_arn)
               for e in page["events"] if e["type"] == "PassStateEntered"]
    assert "Recovered" not in entered and "Completed" not in entered, (
        f"a catcher or the success path ran after the intrinsic failure: {entered!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
