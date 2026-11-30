"""intrinsic-uuid-feeds-nested-intrinsics-as-a-v4-string."""
from __future__ import annotations

import hashlib
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-uuid-feeds-nested-intrinsics-as-a-v4-string"
GROUP = "intrinsic_functions"
SERVICES = ["stepfunctions"]

_DONE = {"SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED"}
_V4 = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
_PREFIX = "\u043a\u043b\u044e\u0447-"


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """States.UUID takes no arguments and yields a lowercase v4 string that later intrinsics
    split, hash and format as text after a non-ASCII (Cyrillic) literal prefix kept intact, and
    that States.Array wraps as a one-element array.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    sfn = ctx.client("stepfunctions")
    machine = _machine(ctx, sfn, _role(ctx), {
        "StartAt": "Mint",
        "States": {
            "Mint": {
                "Type": "Pass",
                "Parameters": {
                    "id.$": "States.UUID()",
                    "wrapped.$": "States.Array(States.UUID())",
                },
                "ResultPath": "$.minted",
                "Next": "Derive",
            },
            "Derive": {
                "Type": "Pass",
                "Parameters": {
                    "id.$": "$.minted.id",
                    "wrapped.$": "$.minted.wrapped",
                    "wrapped_len.$": "States.ArrayLength($.minted.wrapped)",
                    "groups.$": "States.StringSplit($.minted.id, '-')",
                    "sha256.$": "States.Hash($.minted.id, 'SHA-256')",
                    "labelled.$": f"States.Format('{_PREFIX}{{}}', $.minted.id)",
                },
                "End": True,
            },
        },
    })

    desc = _execute(ctx, sfn, machine, {})
    assert desc["status"] == "SUCCEEDED", (
        f"the execution ended {desc['status']!r}: error={desc.get('error')!r} "
        f"cause={desc.get('cause')!r}"
    )
    out = json.loads(desc["output"])
    ident = out["id"]
    assert isinstance(ident, str) and _V4.fullmatch(ident), (
        f"States.UUID() gave {ident!r}, not a lowercase version 4 UUID string"
    )
    assert out["groups"] == ident.split("-"), (
        f"StringSplit of the UUID on '-' gave {out['groups']!r}, expected {ident.split('-')!r}"
    )
    assert [len(g) for g in out["groups"]] == [8, 4, 4, 4, 12], (
        f"the UUID's dash-separated groups have lengths {[len(g) for g in out['groups']]!r}"
    )
    want_sha = hashlib.sha256(ident.encode("utf-8")).hexdigest()
    assert out["sha256"] == want_sha, (
        f"Hash(uuid, 'SHA-256') gave {out['sha256']!r}, expected {want_sha!r} over the UUID text"
    )
    assert out["labelled"] == _PREFIX + ident, (
        f"Format with a non-ASCII literal gave {out['labelled']!r}, expected {_PREFIX + ident!r}"
    )
    wrapped = out["wrapped"]
    assert out["wrapped_len"] == 1 and len(wrapped) == 1, (
        f"States.Array(States.UUID()) gave {wrapped!r} of reported length {out['wrapped_len']!r}"
    )
    assert _V4.fullmatch(str(wrapped[0])) and wrapped[0] != ident, (
        f"the wrapped UUID {wrapped[0]!r} is not a second, distinct v4 UUID"
    )
    _retire(ctx, sfn, machine)


def _role(ctx) -> str:
    """A role Step Functions may assume; Pass states call nothing, so it carries no policy."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfn-uuid-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _machine(ctx, sfn, role_arn: str, definition: dict) -> str:
    """Create a STANDARD machine, retrying only while the new role is not yet assumable."""
    name = ctx.unique_name("sim2real-sfn-uuid-")
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, roleArn=role_arn, definition=json.dumps(definition),
                type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
            continue
        ctx.on_cleanup(_teardown(lambda: sfn.delete_state_machine(stateMachineArn=arn),
                                 "StateMachineDoesNotExist"))
        return arn
    raise AssertionError("CreateStateMachine never accepted the role")


def _retire(ctx, sfn, arn: str) -> None:
    """Delete the machine and poll until it is gone, so the role it uses outlives it."""
    sfn.delete_state_machine(stateMachineArn=arn)
    budget = max(30.0, _time_left(ctx) - 45.0)
    deadline = time.monotonic() + budget
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine still {status!r} {budget:.0f} s after its delete")
        time.sleep(2)


def _execute(ctx, sfn, machine: str, payload: dict) -> dict:
    """Start one execution and poll DescribeExecution to a terminal status."""
    arn = sfn.start_execution(stateMachineArn=machine, input=json.dumps(payload))["executionArn"]
    ctx.on_cleanup(_teardown(lambda: _stop(sfn, arn), "ExecutionDoesNotExist"))
    deadline = time.monotonic() + max(20.0, min(120.0, _time_left(ctx) - 30.0))
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] in _DONE:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still {desc['status']!r} at its deadline")
        time.sleep(1)


def _stop(sfn, arn: str) -> None:
    if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=arn)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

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
