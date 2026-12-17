"""jsonata-trim-substring-before-after-and-base64-transform-execution-input."""
from __future__ import annotations

import base64
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-trim-substring-before-after-and-base64-transform-execution-input"
GROUP = "jsonata_functions"
SERVICES = ["stepfunctions"]

_TERMINAL = ("SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED")
_STATE = "Reshape"
_FIELDS = {
    "trimmed": "$trim($states.input.padded)",
    "before": "$substringBefore($states.input.pair, '=')",
    "after": "$substringAfter($states.input.pair, '=')",
    "beforeMissing": "$substringBefore($states.input.plain, '#')",
    "afterMissing": "$substringAfter($states.input.plain, '#')",
    "encoded": "$base64encode($states.input.pair)",
    "decoded": "$base64decode($states.input.encoded)",
    "roundTrip": "$base64decode($base64encode($states.input.plain))",
}


def _bounded(ctx, cap_s: float) -> float:
    """A wait no longer than ``cap_s`` and never past what the runner leaves the check."""
    left = ctx.time_left()
    return cap_s if left is None else max(10.0, min(cap_s, left - 25.0))


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _retire_machine(ctx, sfn, arn: str) -> None:
    """Delete the machine and poll until it no longer describes as ACTIVE, before its role goes."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
            return
        raise
    stop = time.monotonic() + _bounded(ctx, 40.0)
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        # Every execution has ended, so a DELETING machine runs nothing that assumes the role.
        if status == "DELETING":
            return
        if time.monotonic() > stop:
            raise AssertionError(f"deleted state machine still reads {status!r}")
        time.sleep(2)


def _machine(ctx, sfn, output) -> str:
    """A STANDARD JSONata machine of one Pass state, under its own permissionless role."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-sfntext-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                       "Principal": {"Service": "states.amazonaws.com"}}],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    definition = {
        "QueryLanguage": "JSONata",
        "StartAt": _STATE,
        "States": {_STATE: {"Type": "Pass", "Output": output, "End": True}},
    }
    name = ctx.unique_name("sim2real-sfntext-")
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            # A fresh role is not assumable by Step Functions until IAM has propagated it.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
            continue
        ctx.on_cleanup(lambda a=arn: _retire_machine(ctx, sfn, a))
        return arn
    raise AssertionError("the execution role was never accepted")


def _finish(ctx, sfn, machine: str, payload: dict) -> tuple[dict, list]:
    """Start one execution, poll it to a terminal status, and return it with its history types."""
    run_arn = sfn.start_execution(
        stateMachineArn=machine, name=ctx.unique_name("text-"), input=json.dumps(payload),
    )["executionArn"]
    stop = time.monotonic() + _bounded(ctx, 120.0)
    while True:
        desc = sfn.describe_execution(executionArn=run_arn)
        if desc["status"] in _TERMINAL:
            break
        if time.monotonic() > stop:
            raise AssertionError(f"execution still {desc['status']!r} at its deadline")
        time.sleep(1)
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=run_arn)
    return desc, [e for page in pages for e in page["events"]]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """JSONata $trim collapses whitespace runs, $substringBefore and $substringAfter split at the first
    separator or return the whole string without one, and $base64encode and $base64decode invert.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    sfn = ctx.client("stepfunctions")
    machine = _machine(ctx, sfn, {k: "{% " + v + " %}" for k, v in _FIELDS.items()})

    head = ctx.unique_name("k")
    tail = ctx.unique_name("v")
    pair = f"{head}={tail}=x"
    padded = f" \t {head}   {tail}\n  "
    payload = {"pair": pair, "padded": padded, "plain": tail,
               "encoded": base64.b64encode(pair.encode("ascii")).decode("ascii")}
    desc, events = _finish(ctx, sfn, machine, payload)
    assert desc["status"] == "SUCCEEDED", (
        f"execution ended {desc['status']!r}: error={desc.get('error')!r} cause={desc.get('cause')!r}"
    )
    got = json.loads(desc["output"])
    want = {
        "trimmed": f"{head} {tail}",
        "before": head,
        "after": f"{tail}=x",
        "beforeMissing": tail,
        "afterMissing": tail,
        "encoded": payload["encoded"],
        "decoded": pair,
        "roundTrip": tail,
    }
    for key, expected in want.items():
        assert key in got and got[key] == expected, (
            f"{_FIELDS[key]} over {payload!r} gave {got.get(key, '<absent>')!r}, expected {expected!r}"
        )
    assert set(got) == set(want), f"output keys {sorted(got)!r}, expected {sorted(want)!r}"
    exited = [e["stateExitedEventDetails"] for e in events if e["type"] == "PassStateExited"]
    assert len(exited) == 1 and json.loads(exited[0]["output"]) == got, (
        f"the Pass state's exited output {exited!r} differs from the execution output"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
