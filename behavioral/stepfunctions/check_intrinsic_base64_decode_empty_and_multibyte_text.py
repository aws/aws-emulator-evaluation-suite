"""intrinsic-base64-decode-empty-and-multibyte-text."""
from __future__ import annotations

import base64
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-base64-decode-empty-and-multibyte-text"
GROUP = "intrinsic_functions"
SERVICES = ["stepfunctions"]

_DONE = ("SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED")

# One sample per UTF-8 width: 1, 2, 3 and 4 bytes per character.
_SAMPLES = {
    "single": "Z",
    "latin": "crème brûlée",
    "cjk": "東京の空",
    "astral": "\U0001F680 launch \U0001F308",
}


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
    name = ctx.unique_name("sim2real-b64dec-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": "b64-decode"}],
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
    name = ctx.unique_name("sim2real-b64dec-sm-")
    delay = 1.0
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                type="STANDARD", tags=[{"key": "sim2real", "value": "b64-decode"}],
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
        stateMachineArn=sm_arn, name=ctx.unique_name("sim2real-b64dec-x-"),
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
    """States.Base64Decode turns an empty string into an empty string and restores 1- to 4-byte
    UTF-8 text exactly, in the execution output and in the Pass state's exited event.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    sfn = ctx.client("stepfunctions")
    params = {"empty.$": "States.Base64Decode($.enc.empty)"}
    params.update({f"{k}.$": f"States.Base64Decode($.enc.{k})" for k in _SAMPLES})
    definition = {
        "StartAt": "Decode",
        "States": {"Decode": {"Type": "Pass", "Parameters": params, "End": True}},
    }
    sm_arn = _machine(ctx, definition, _role(ctx))

    encoded = {k: base64.b64encode(v.encode("utf-8")).decode("ascii") for k, v in _SAMPLES.items()}
    encoded["empty"] = ""
    desc = _execute(ctx, sm_arn, {"enc": encoded})
    assert desc["status"] == "SUCCEEDED", (
        f"decoding must succeed, got {desc['status']!r} error={desc.get('error')!r} "
        f"cause={desc.get('cause')!r}"
    )

    want = dict(_SAMPLES, empty="")
    out = json.loads(desc["output"])
    assert out == want, f"Base64Decode output {out!r}, expected {want!r}"

    history = _pass_outputs(sfn, desc["executionArn"])
    assert history.get("Decode") == want, (
        f"the Decode state's exited event carries {history.get('Decode')!r}, expected {want!r}"
    )

    # Deleting takes longer than the teardown window, so the body waits for it before the role goes.
    _drop_machine(sfn, sm_arn, max(30.0, min(240.0, _time_left(ctx) - 40.0)))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
