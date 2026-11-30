"""intrinsic-hash-algorithm-from-path-matches-digest."""
from __future__ import annotations

import hashlib
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-hash-algorithm-from-path-matches-digest"
GROUP = "intrinsic_functions"
SERVICES = ["stepfunctions"]

_DONE = ("SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED")

def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _gone(fn, *codes):
    """Run a delete; only the resource's own not-found codes count as already deleted."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


def _role(ctx):
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-hashpath-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": "hashpath"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda n=name: _gone(lambda: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _drop_machine(sfn, arn, budget_s):
    """Delete the machine and wait until it can no longer be described."""
    _gone(lambda: sfn.delete_state_machine(stateMachineArn=arn), "StateMachineDoesNotExist")
    deadline = time.monotonic() + budget_s
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine still describable {budget_s:.0f}s after delete")
        time.sleep(2)


def _machine(ctx, definition, role_arn):
    sfn = ctx.client("stepfunctions")
    name = ctx.unique_name("sim2real-hashpath-sm-")
    delay = 1.0
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                type="STANDARD", tags=[{"key": "sim2real", "value": "hashpath"}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # A role created moments ago may not yet be assumable by the service.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 8.0)
    ctx.on_cleanup(lambda a=arn: _drop_machine(sfn, a, 40.0))
    return arn


def _execute(ctx, sm_arn, payload):
    sfn = ctx.client("stepfunctions")
    ex_arn = sfn.start_execution(
        stateMachineArn=sm_arn, name=ctx.unique_name("sim2real-hashpath-x-"),
        input=json.dumps(payload),
    )["executionArn"]
    deadline = time.monotonic() + max(20.0, min(120.0, _time_left(ctx) - 60.0))
    while True:
        desc = sfn.describe_execution(executionArn=ex_arn)
        if desc["status"] in _DONE:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still {desc['status']!r} at its deadline")
        time.sleep(1)


def _pass_outputs(sfn, ex_arn):
    """Every PassStateExited output in the execution history, keyed by state name."""
    seen = {}
    for page in sfn.get_paginator("get_execution_history").paginate(executionArn=ex_arn):
        for ev in page["events"]:
            if ev["type"] == "PassStateExited":
                det = ev["stateExitedEventDetails"]
                seen[det["name"]] = json.loads(det["output"])
    return seen


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """States.Hash with the algorithm read from the input returns the lowercase hex digest of the
    text's UTF-8 bytes, and a different algorithm or text yields that input's own digest.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    sfn = ctx.client("stepfunctions")
    definition = {
        "StartAt": "Digest",
        "States": {"Digest": {"Type": "Pass", "Parameters": {
            "digest.$": "States.Hash($.Data, $.Algorithm)",
            "algorithm.$": "$.Algorithm",
        }, "End": True}},
    }
    sm_arn = _machine(ctx, definition, _role(ctx))

    order = "Order 1187 packed: 3 items, ships Tuesday"
    cases = [
        (order, "SHA-256", hashlib.sha256),
        (order, "MD5", hashlib.md5),
        (order + ".", "SHA-256", hashlib.sha256),
        # Two-, three- and four-byte UTF-8 sequences, whose UTF-16 bytes hash differently.
        ("Caf\u00e9 \u6771\u4eac \U0001f680", "SHA-256", hashlib.sha256),
    ]
    digests = []
    for data, alg, fn in cases:
        desc = _execute(ctx, sm_arn, {"Data": data, "Algorithm": alg})
        assert desc["status"] == "SUCCEEDED", (
            f"Hash({data!r}, {alg!r}) must succeed, got {desc['status']!r} "
            f"error={desc.get('error')!r} cause={desc.get('cause')!r}"
        )
        want = {"digest": fn(data.encode("utf-8")).hexdigest(), "algorithm": alg}
        out = json.loads(desc["output"])
        assert out == want, f"Hash({data!r}, {alg!r}) gave {out!r}, expected {want!r}"
        exited = _pass_outputs(sfn, desc["executionArn"]).get("Digest")
        assert exited == want, f"the Digest state's exited event carries {exited!r}, expected {want!r}"
        digests.append(out["digest"])

    assert len(set(digests)) == len(cases), (
        f"{len(cases)} distinct inputs must give {len(cases)} digests, got {digests!r}"
    )

    # Deleting takes longer than the teardown window, so the body waits for it before the role goes.
    _drop_machine(sfn, sm_arn, max(30.0, min(240.0, _time_left(ctx) - 40.0)))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
