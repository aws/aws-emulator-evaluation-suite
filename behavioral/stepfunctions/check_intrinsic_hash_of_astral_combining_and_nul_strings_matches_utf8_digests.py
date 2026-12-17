"""intrinsic-hash-of-astral-combining-and-nul-strings-matches-utf8-digests."""
from __future__ import annotations

import hashlib
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-hash-of-astral-combining-and-nul-strings-matches-utf8-digests"
GROUP = "intrinsic_functions"
SERVICES = ["stepfunctions"]

_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})




def _seconds_left(ctx, fallback: float = 300.0) -> float:
    left = ctx.time_left()
    return fallback if left is None else left


def _ignore_gone(undo, *gone_codes: str):
    """Run ``undo``; only the named not-found codes are read as already deleted."""
    def runner() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise
    return runner


def _wait_machine_absent(sfn, arn: str, budget_s: float) -> None:
    """Poll DescribeStateMachine until it answers StateMachineDoesNotExist."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine still readable {budget_s:.0f}s after its delete")
        time.sleep(2.0)


def _remove_machine(sfn, arn: str, budget_s: float) -> None:
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    _wait_machine_absent(sfn, arn, budget_s)


def _remove_role_after_machines(iam, sfn, role: str, machines: list) -> None:
    """Delete the role only once no machine created with it can still be read."""
    for arn in machines:
        _wait_machine_absent(sfn, arn, 30.0)
    try:
        iam.delete_role(RoleName=role)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _create_machine(ctx, sfn, role_arn: str, definition: dict, machines: list) -> str:
    name = ctx.unique_name("sim2real-hash-utf8-")
    last = None
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn, type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException":
                raise
            last = exc
            # A new role's trust policy has no readiness signal; back off before reusing it.
            time.sleep(min(1.5 * 2 ** attempt, 10.0))
            continue
        machines.append(arn)
        ctx.on_cleanup(lambda a=arn: _remove_machine(sfn, a, 40.0))
        return arn
    raise AssertionError(f"CreateStateMachine kept refusing the new role: {last!r}")


def _stop_if_running(sfn, arn: str) -> None:
    if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=arn, error="teardown")


def _run_to_end(ctx, sfn, machine_arn: str, payload: dict) -> dict:
    exec_arn = sfn.start_execution(
        stateMachineArn=machine_arn, name=ctx.unique_name("exe-"), input=json.dumps(payload)
    )["executionArn"]
    ctx.on_cleanup(_ignore_gone(lambda a=exec_arn: _stop_if_running(sfn, a),
                                "ExecutionDoesNotExist"))
    deadline = time.monotonic() + max(20.0, min(120.0, _seconds_left(ctx) / 3))
    while True:
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution never left RUNNING: {desc!r}")
        time.sleep(1.0)


def _history(sfn, exec_arn: str) -> list:
    events: list = []
    for page in sfn.get_paginator("get_execution_history").paginate(executionArn=exec_arn):
        events.extend(page["events"])
    return events


# Code points outside the Basic Multilingual Plane are four bytes in UTF-8 and two units in
# UTF-16; 5,000 of them are within the 10,000-character data limit however it is counted.
_TEXTS = {
    "astral": "\U0001d11e\U0001f600",
    "combining": "e\u0301",
    "precomposed": "\u00e9",
    "nul": "a\u0000b",
    "zero": "0",
    "astral_run": "\U0001f600" * 5000,
}
_ALGS = {"SHA-256": "sha256", "MD5": "md5"}


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """States.Hash digests the UTF-8 bytes of astral, combining, NUL and digit-only strings
    exactly, without normalising, so e plus a combining acute and precomposed e-acute differ.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    params = {}
    for key in _TEXTS:
        for alg in _ALGS:
            params[f"{key}_{_ALGS[alg]}.$"] = f"States.Hash($.texts.{key}, '{alg}')"
    definition = {
        "StartAt": "Digest",
        "States": {"Digest": {"Type": "Pass", "Parameters": params, "End": True}},
    }
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-hash-utf8-role-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    machines: list = []
    ctx.on_cleanup(lambda: _remove_role_after_machines(iam, sfn, role, machines))
    machine = _create_machine(ctx, sfn, role_arn, definition, machines)

    done = _run_to_end(ctx, sfn, machine, {"texts": _TEXTS})
    assert done["status"] == "SUCCEEDED", (
        f"hashing every text must succeed, got {done['status']!r} {done.get('cause')!r}"
    )
    out = json.loads(done["output"])
    expected = {
        f"{key}_{name}": hashlib.new(name, text.encode("utf-8")).hexdigest()
        for key, text in _TEXTS.items() for name in _ALGS.values()
    }
    assert sorted(out) == sorted(expected), f"output keys were {sorted(out)!r}"
    for field, digest in expected.items():
        assert out[field] == digest, (
            f"{field} was {out[field]!r}; the digest of the UTF-8 bytes is {digest!r}"
        )
    assert out["combining_sha256"] != out["precomposed_sha256"], (
        f"a decomposed and a precomposed e-acute hashed alike: {out['combining_sha256']!r}"
    )

    # Deletion of a machine can take minutes; the role is kept until it is gone.
    _remove_machine(sfn, machine, max(30.0, _seconds_left(ctx) - 45.0))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
