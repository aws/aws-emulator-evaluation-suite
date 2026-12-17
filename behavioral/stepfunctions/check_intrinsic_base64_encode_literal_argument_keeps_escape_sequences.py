"""intrinsic-base64-encode-literal-argument-keeps-escape-sequences."""
from __future__ import annotations

import base64
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-base64-encode-literal-argument-keeps-escape-sequences"
GROUP = "intrinsics"
SERVICES = ["stepfunctions"]

# Each literal is the text between the quotes exactly as the definition carries it.
_LITERALS = {
    "escaped": "it\\'s \\{x\\} and \\\\ back",
    "braces": "a{b}",
    "empty": "",
    "unicode": "é😀 日本",
}
_OPEN_BACKSLASH = "States.Base64Encode('a\\b')"
_ROLE_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})
_STOPPED = frozenset({"SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED"})


def _unless_absent(fn, *absent):
    """Run a delete, treating only ``absent`` error codes as the resource already gone."""

    def go() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return go


def _bound(ctx, ceiling: float) -> float:
    left = ctx.time_left()
    return ceiling if left is None else max(10.0, min(ceiling, left - 25.0))


def _states_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfn-b64lit-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=_ROLE_TRUST,
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_unless_absent(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _discard(ctx, sfn, arn: str) -> None:
    """Delete the machine, then wait until it reads DELETING or not found."""
    _unless_absent(lambda: sfn.delete_state_machine(stateMachineArn=arn),
                   "StateMachineDoesNotExist")()
    deadline = time.monotonic() + _bound(ctx, 50.0)
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn).get("status")
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if status == "DELETING":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"machine still {status!r} after its delete")
        time.sleep(2)


def _create(ctx, sfn, role_arn: str, name: str, parameters: dict) -> dict:
    """CreateStateMachine of one Pass state named 'Encode'; IAM propagation is retried."""
    definition = json.dumps({"StartAt": "Encode", "States": {
        "Encode": {"Type": "Pass", "Parameters": parameters, "End": True}}})
    for attempt in range(8):
        try:
            return sfn.create_state_machine(name=name, definition=definition, roleArn=role_arn,
                                            tags=[{"key": "sim2real", "value": CHECK}])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 8))
    raise AssertionError("state machine was never created")


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _stop_open(sfn, arn: str) -> None:
    try:
        if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
            sfn.stop_execution(executionArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ExecutionDoesNotExist":
            raise


def _execute(ctx, sfn, machine: str, document: dict) -> dict:
    arn = sfn.start_execution(stateMachineArn=machine, name=ctx.unique_name("b64lit-"),
                              input=json.dumps(document))["executionArn"]
    ctx.on_cleanup(lambda a=arn: _stop_open(sfn, a))
    deadline = time.monotonic() + _bound(ctx, 90.0)
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] in _STOPPED:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still {desc['status']!r} when the wait ended")
        time.sleep(1)


def _machine_names(sfn) -> set:
    pages = sfn.get_paginator("list_state_machines").paginate()
    return {m["name"] for page in pages for m in page["stateMachines"]}


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "concern:representation", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A quoted literal passed to States.Base64Encode is encoded with its backslash escapes kept as
    written and bare braces allowed, matching the path form; a lone backslash fails CreateStateMachine.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    sfn = ctx.client("stepfunctions")
    role_arn = _states_role(ctx)
    params = {f"{key}.$": f"States.Base64Encode('{text}')" for key, text in _LITERALS.items()}
    params["fromPath.$"] = "States.Base64Encode($.escaped)"
    name = ctx.unique_name("sim2real-sfn-b64lit-")
    machine = _create(ctx, sfn, role_arn, name, params)["stateMachineArn"]
    ctx.on_cleanup(lambda a=machine: _discard(ctx, sfn, a))

    done = _execute(ctx, sfn, machine, {"escaped": _LITERALS["escaped"]})
    assert done["status"] == "SUCCEEDED", (
        f"encoding the literals must succeed, got {done['status']!r} "
        f"error={done.get('error')!r} cause={done.get('cause')!r}")
    out = json.loads(done["output"])
    for key, text in _LITERALS.items():
        want = base64.b64encode(text.encode("utf-8")).decode("ascii")
        assert out.get(key) == want, (
            f"Base64Encode('{text}') must encode the literal's characters {text!r} as {want!r}, "
            f"got {out.get(key)!r}")
    assert out.get("fromPath") == out["escaped"], (
        f"the same text read from a path must encode identically, got {out.get('fromPath')!r} "
        f"against {out['escaped']!r}")

    rejected_name = ctx.unique_name("sim2real-sfn-b64lit-")

    def _create_open_backslash() -> dict:
        made = _create(ctx, sfn, role_arn, rejected_name, {"value.$": _OPEN_BACKSLASH})
        ctx.on_cleanup(lambda a=made["stateMachineArn"]: _discard(ctx, sfn, a))
        return made

    code, message = _refusal(_create_open_backslash)
    assert (code, message) == (
        "InvalidDefinition",
        "Invalid State Machine Definition: 'SCHEMA_VALIDATION_FAILED: The value for the field "
        "'value.$' must be a valid JSONPath or a valid intrinsic function call at "
        "/States/Encode/Parameters'"), (
        f"a lone backslash in a literal must be refused at create, got {code!r}: {message!r}")
    names = _machine_names(sfn)
    assert rejected_name not in names, "the refused definition left a state machine behind"
    assert name in names, "the accepted machine must still list beside the refused one"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
