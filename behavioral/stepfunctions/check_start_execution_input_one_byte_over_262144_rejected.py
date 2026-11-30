"""start-execution-input-one-byte-over-262144-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-execution-input-one-byte-over-262144-rejected"
GROUP = "input-limits"
SERVICES = ["stepfunctions"]

_MAX_INPUT_BYTES = 262144
_TERMINAL = ("SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED")
_OVER_LIMIT = (
    "1 validation error detected: Value at 'input' failed to satisfy constraint: "
    "Member must have size less than or equal to 262144 bytes in UTF-8 encoding"
)


@tags(
    "axis:rejection",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
    "cap:c3",
)
def run(ctx) -> None:
    """StartExecution refuses an input one UTF-8 byte over 262144, ASCII or multibyte text of
    fewer characters, and starts nothing, while an input of exactly 262144 bytes runs.

    Reference: https://docs.aws.amazon.com/step-functions/latest/apireference/API_StartExecution.html
    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/service-quotas.html
    """
    sfn = ctx.client("stepfunctions")
    role_arn = _role_for_states(ctx)
    definition = {
        "StartAt": "Echo",
        "States": {
            "Echo": {
                "Type": "Pass",
                "Parameters": {"marker.$": "$.marker"},
                "End": True,
            }
        },
    }
    sm_arn = _create_standard(ctx, sfn, definition, role_arn)

    at_limit = _ascii_input("at-limit", _MAX_INPUT_BYTES)
    ascii_over = _ascii_input("ascii-over", _MAX_INPUT_BYTES + 1)
    wide_over = _two_byte_input("wide-over", _MAX_INPUT_BYTES + 1)
    for label, doc, size in (("at-limit", at_limit, _MAX_INPUT_BYTES),
                             ("ascii-over", ascii_over, _MAX_INPUT_BYTES + 1),
                             ("wide-over", wide_over, _MAX_INPUT_BYTES + 1)):
        assert len(doc.encode("utf-8")) == size, (
            f"the {label} input is {len(doc.encode('utf-8'))!r} bytes, expected {size!r}"
        )
    assert len(wide_over) <= _MAX_INPUT_BYTES // 2 + 100, (
        f"the multibyte input has {len(wide_over)!r} characters; it must stay far under the limit"
    )

    control_arn = sfn.start_execution(
        stateMachineArn=sm_arn, name=ctx.unique_name("sim2real-limit-ok-"), input=at_limit
    )["executionArn"]
    ctx.on_cleanup(lambda a=control_arn: _finish_execution(sfn, a))
    control = _poll_terminal(ctx, sfn, control_arn)
    assert control["status"] == "SUCCEEDED", (
        f"the {_MAX_INPUT_BYTES!r}-byte control ended {control['status']!r}: "
        f"{control.get('error')!r} {control.get('cause')!r}"
    )
    assert json.loads(control["output"]) == {"marker": "at-limit"}, (
        f"the control's output is {control['output']!r}, expected the at-limit marker"
    )

    for label, doc in (("ascii-over", ascii_over), ("wide-over", wide_over)):
        got = _refusal(lambda d=doc: sfn.start_execution(
            stateMachineArn=sm_arn, name=ctx.unique_name("sim2real-limit-over-"), input=d
        ), sfn)
        assert got == ("ValidationException", 400, _OVER_LIMIT), (
            f"the {label} input of {_MAX_INPUT_BYTES + 1!r} bytes got {got!r}, expected "
            f"ValidationException 400 {_OVER_LIMIT!r}"
        )

    started = _listed_once_visible(sfn, sm_arn, control_arn)
    assert started == {control_arn}, (
        f"the state machine lists {len(started)!r} execution(s), expected only the control; "
        f"control listed: {control_arn in started!r}"
    )


def _ascii_input(marker: str, total_bytes: int) -> str:
    doc = {"marker": marker, "fill": ""}
    room = total_bytes - len(json.dumps(doc, separators=(",", ":")).encode())
    doc["fill"] = "z" * room
    return json.dumps(doc, separators=(",", ":"))


def _two_byte_input(marker: str, total_bytes: int) -> str:
    """Exactly ``total_bytes`` UTF-8 bytes, nearly all of them two-byte characters."""
    doc = {"marker": marker, "fill": ""}
    room = total_bytes - len(json.dumps(doc, separators=(",", ":")).encode())
    pairs, odd = divmod(room, 2)
    doc["fill"] = "ß" * pairs + "z" * odd
    return json.dumps(doc, ensure_ascii=False, separators=(",", ":"))


def _refusal(call, sfn):
    """(code, HTTP status, message) of the refused call; a success raises after stopping it."""
    try:
        resp = call()
    except ClientError as exc:
        return (
            exc.response["Error"]["Code"],
            exc.response["ResponseMetadata"]["HTTPStatusCode"],
            exc.response["Error"].get("Message", ""),
        )
    _finish_execution(sfn, resp["executionArn"])
    raise AssertionError("StartExecution accepted an input over 262144 UTF-8 bytes")


def _listed_once_visible(sfn, sm_arn: str, control_arn: str) -> set:
    """Every listed execution, read once the control is visible in the listing."""
    deadline = time.monotonic() + 30
    while True:
        found = set()
        for page in sfn.get_paginator("list_executions").paginate(stateMachineArn=sm_arn):
            found.update(e["executionArn"] for e in page["executions"])
        if control_arn in found or time.monotonic() > deadline:
            return found
        time.sleep(1)


def _role_for_states(ctx) -> str:
    """An assumable role with no policy: a Pass state calls nothing."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfn-over-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "states.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Description="sim2real role for an input-size workflow",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _create_standard(ctx, sfn, definition, role_arn) -> str:
    name = ctx.unique_name("sim2real-sm-over-")
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name,
                definition=json.dumps(definition),
                roleArn=role_arn,
                type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            # A just-created role becomes assumable after IAM propagation, which has no read.
            time.sleep(min(2 ** attempt, 15))
            continue
        ctx.on_cleanup(lambda a=arn: _remove_state_machine(sfn, a))
        return arn
    raise AssertionError("CreateStateMachine never accepted the new role")


def _remove_state_machine(sfn, arn: str) -> None:
    """Delete, then wait for not-found so the role outlives the state machine."""
    _teardown(lambda: sfn.delete_state_machine(stateMachineArn=arn),
              "StateMachineDoesNotExist")()
    deadline = time.monotonic() + 300
    pause = 1.0
    while time.monotonic() < deadline:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        time.sleep(pause)
        pause = min(pause * 2, 10.0)
    raise AssertionError("DeleteStateMachine had not finished within 300 s")


def _finish_execution(sfn, exec_arn: str) -> None:
    if sfn.describe_execution(executionArn=exec_arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=exec_arn, error="Cleanup", cause="check finished")
    deadline = time.monotonic() + 30
    while True:
        if sfn.describe_execution(executionArn=exec_arn)["status"] in _TERMINAL:
            return
        if time.monotonic() > deadline:
            raise AssertionError("the execution did not reach a terminal status within 30 s")
        time.sleep(1)


def _poll_terminal(ctx, sfn, exec_arn: str) -> dict:
    deadline = time.monotonic() + min(90.0, ctx.time_left() - 30)
    while True:
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] in _TERMINAL:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"the control was still {desc['status']!r} at the deadline")
        time.sleep(1)


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
