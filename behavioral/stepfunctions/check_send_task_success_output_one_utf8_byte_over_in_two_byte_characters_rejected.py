"""send-task-success-output-one-utf8-byte-over-in-two-byte-characters-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-task-success-output-one-utf8-byte-over-in-two-byte-characters-rejected"
GROUP = "activities"
SERVICES = ["stepfunctions", "iam"]

_LIMIT_BYTES = 262144
# "é" is two bytes in UTF-8, so the payloads below stay far under 262144 characters.
_WIDE = "é"
_ENVELOPE = '{"pad":""}'

_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})


def _budget(want_s: float, ctx, reserve_s: float = 45.0) -> float:
    left = ctx.time_left()
    return want_s if left is None else max(1.0, min(want_s, left - reserve_s))


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the over-limit SendTaskSuccess was accepted: {result!r}")


def _output_of_bytes(total: int, tail: str = "") -> str:
    """A JSON object of exactly ``total`` UTF-8 bytes, padded with two-byte characters."""
    room = total - len(_ENVELOPE.encode()) - len(tail.encode())
    assert room >= 0 and room % 2 == 0, f"cannot pad {total!r} bytes with two-byte characters"
    return json.dumps({"pad": _WIDE * (room // 2) + tail}, ensure_ascii=False, separators=(",", ":"))


def _make_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-behav-stsbytes-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _delete_machine_and_wait(sfn, arn: str, budget_s: float) -> None:
    """Deletes the state machine and waits until it no longer describes, so its role outlives it."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + budget_s
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine still {status!r} after {budget_s}s of deleting")
        time.sleep(2.0)


def _make_machine(ctx, sfn, activity_arn: str, role_arn: str) -> str:
    """CreateStateMachine, retrying with backoff only the denial a just-created role gets."""
    definition = json.dumps({
        "StartAt": "Await",
        "States": {"Await": {"Type": "Task", "Resource": activity_arn,
                             "TimeoutSeconds": 600, "End": True}},
    })
    name = ctx.unique_name("sim2real-behav-stsbytes-sm-")
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=definition, roleArn=role_arn, type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2.0 * 1.5 ** attempt, 10.0))
            continue
        ctx.on_cleanup(_teardown(
            lambda: _delete_machine_and_wait(sfn, arn, _budget(120.0, ctx, 5.0)),
            "StateMachineDoesNotExist",
        ))
        return arn
    raise AssertionError("unreachable")


def _stop(sfn, arn: str) -> None:
    if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=arn, error="Teardown", cause="the check finished")


def _await_token(ctx, poller, activity_arn: str) -> str:
    deadline = time.monotonic() + _budget(150.0, ctx)
    while time.monotonic() < deadline:
        token = poller.get_activity_task(activityArn=activity_arn).get("taskToken")
        if token:
            return token
        time.sleep(1.0)
    raise AssertionError("no activity task was handed out while the execution waited on it")


def _settled(ctx, sfn, arn: str) -> dict:
    deadline = time.monotonic() + _budget(120.0, ctx)
    while True:
        described = sfn.describe_execution(executionArn=arn)
        if described["status"] != "RUNNING":
            return described
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING after the task succeeded: {described!r}")
        time.sleep(2.0)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """SendTaskSuccess counts its 262144 output limit in UTF-8 bytes: an output of two-byte
    characters one byte over is refused though far under 262144 characters, and the same task
    then accepts an output of exactly 262144 bytes, which becomes the execution's output.
    """
    sfn = ctx.client("stepfunctions")
    # GetActivityTask holds the connection for up to 60 s when no task is waiting.
    poller = ctx.client("stepfunctions", config=Config(read_timeout=75))

    role_arn = _make_role(ctx)
    activity_arn = sfn.create_activity(
        name=ctx.unique_name("sim2real-behav-stsbytes-act-"),
        tags=[{"key": "sim2real", "value": CHECK}],
    )["activityArn"]
    ctx.on_cleanup(_teardown(lambda: sfn.delete_activity(activityArn=activity_arn),
                             "ActivityDoesNotExist"))
    machine_arn = _make_machine(ctx, sfn, activity_arn, role_arn)

    execution_arn = sfn.start_execution(
        stateMachineArn=machine_arn, name=ctx.unique_name("sim2real-behav-stsbytes-run-"),
        input="{}",
    )["executionArn"]
    ctx.on_cleanup(_teardown(lambda: _stop(sfn, execution_arn), "ExecutionDoesNotExist"))
    token = _await_token(ctx, poller, activity_arn)

    over = _output_of_bytes(_LIMIT_BYTES + 1, tail="x")
    exact = _output_of_bytes(_LIMIT_BYTES)
    assert len(over.encode()) == _LIMIT_BYTES + 1 and len(over) < _LIMIT_BYTES // 2 + 16, (
        f"over-limit payload is {len(over.encode())!r} bytes in {len(over)!r} characters"
    )
    assert len(exact.encode()) == _LIMIT_BYTES, f"exact payload is {len(exact.encode())!r} bytes"

    got = _refusal(lambda: sfn.send_task_success(taskToken=token, output=over))
    want = ("ValidationException",
            "1 validation error detected: Value at 'output' failed to satisfy constraint: "
            f"Member must have size less than or equal to {_LIMIT_BYTES} bytes in UTF-8 encoding")
    assert got == want, f"over-limit output by one byte: expected {want!r}, got {got!r}"

    still = sfn.describe_execution(executionArn=execution_arn)["status"]
    assert still == "RUNNING", f"a refused SendTaskSuccess moved the execution to {still!r}"

    sfn.send_task_success(taskToken=token, output=exact)
    final = _settled(ctx, sfn, execution_arn)
    assert final["status"] == "SUCCEEDED", (
        f"the execution ended {final['status']!r} after an exactly {_LIMIT_BYTES}-byte output: "
        f"{final.get('error')!r} {final.get('cause')!r}"
    )
    delivered = json.loads(final["output"])
    expected = json.loads(exact)
    assert delivered == expected, (
        f"the execution output differs from the task output: {len(delivered.get('pad', ''))!r} "
        f"padding characters, expected {len(expected['pad'])!r}"
    )

    # Deleting a state machine outlasts the teardown window, and its role must outlive it.
    _delete_machine_and_wait(sfn, machine_arn, _budget(300.0, ctx, 30.0))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
