"""intrinsic-json-to-string-escapes-control-characters-and-serializes-the-execution-input."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-json-to-string-escapes-control-characters-and-serializes-the-execution-input"
GROUP = "intrinsics"
SERVICES = ["stepfunctions"]

_PARAMETERS = {
    "note.$": "States.JsonToString($.note)",
    "input.$": "States.JsonToString($$.Execution.Input)",
    "whole.$": "States.JsonToString($)",
}
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _deadline(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    budget = cap_s if left is None else min(cap_s, max(left - 20.0, 5.0))
    return time.monotonic() + budget


def _delete_machine(ctx, sfn, machine_arn: str) -> None:
    """Delete the machine and wait until it is DELETING or gone, so its role outlives it."""
    sfn.delete_state_machine(stateMachineArn=machine_arn)
    end = _deadline(ctx, 60.0)
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=machine_arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if status == "DELETING":
            return
        if time.monotonic() > end:
            raise AssertionError(f"state machine is still {status!r} after its delete")
        time.sleep(1)


def _stop_if_running(sfn, execution_arn: str) -> None:
    if sfn.describe_execution(executionArn=execution_arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=execution_arn, error="sim2real.cleanup")


def _create_machine(ctx, sfn, role_arn: str, definition: dict) -> str:
    """A STANDARD machine; retries only while the new role's trust propagates."""
    name = ctx.unique_name("sim2real-j2s-ctl-")
    for attempt in range(8):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
            continue
        ctx.on_cleanup(_teardown(lambda a=arn: _delete_machine(ctx, sfn, a),
                                 "StateMachineDoesNotExist"))
        return arn
    raise AssertionError("state machine was never created")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """States.JsonToString escapes newline, tab and other control characters as JSON escapes while
    keeping '/' and U+2028 raw, and serializes $$.Execution.Input and $ to the same compact text.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    role = ctx.unique_name("sim2real-j2s-ctl-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Description="sim2real Pass-only state machine role",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    definition = {
        "StartAt": "Encode",
        "States": {"Encode": {"Type": "Pass", "Parameters": _PARAMETERS, "End": True}},
    }
    machine = _create_machine(ctx, sfn, role_arn, definition)

    token = ctx.unique_name("t-")
    note = f"l1\nl2\tt\u0001/<>\u2028{token}"
    payload = {"note": note, "count": 3, "flags": ["a", None, True],
               "nested": {"z": 1, "a": {"b": token}}}
    execution_arn = sfn.start_execution(
        stateMachineArn=machine, input=json.dumps(payload, indent=2))["executionArn"]
    ctx.on_cleanup(_teardown(lambda e=execution_arn: _stop_if_running(sfn, e),
                             "ExecutionDoesNotExist"))
    end = _deadline(ctx, 120.0)
    while True:
        desc = sfn.describe_execution(executionArn=execution_arn)
        if desc["status"] != "RUNNING":
            break
        if time.monotonic() > end:
            raise AssertionError("the execution is still RUNNING")
        time.sleep(1)

    assert desc["status"] == "SUCCEEDED", (
        f"JsonToString ended {desc['status']!r}: error={desc.get('error')!r} "
        f"cause={desc.get('cause')!r}"
    )
    out = json.loads(desc["output"])
    want_note = json.dumps(note, ensure_ascii=False)
    assert out["note"] == want_note, (
        f"JsonToString($.note) gave {out['note']!r}, expected {want_note!r}"
    )
    assert "\\n" in out["note"] and "\n" not in out["note"], (
        f"a newline must appear as the two characters \\n, got {out['note']!r}"
    )
    assert json.loads(out["note"]) == note, f"{out['note']!r} does not parse back to the note"
    compact = json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
    assert out["input"] == compact, (
        f"JsonToString($$.Execution.Input) gave {out['input']!r}, expected {compact!r}"
    )
    assert out["whole"] == compact, f"JsonToString($) gave {out['whole']!r}, expected {compact!r}"
    assert sorted(out) == ["input", "note", "whole"], f"output keys were {sorted(out)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
