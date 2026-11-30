"""intrinsic-json-to-string-serialises-an-operand-of-every-json-type."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-json-to-string-serialises-an-operand-of-every-json-type"
GROUP = "intrinsic_functions"
SERVICES = ["stepfunctions"]

# Each field's operand and the JSON value that operand denotes.
_OPERANDS = {
    "text": ("'plain words'", "plain words"),
    "whole": ("42", 42),
    "flag": ("true", True),
    "nothing": ("null", None),
    "built": ("States.Array(1, 'x')", [1, "x"]),
    "quoted": ("$.quoted", 'say "hi"'),
    "record": ("$.record", {"b": [1, 2.5], "a": False}),
}
_DONE = ("SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED")


def _wait_budget(ctx, cap: float = 120.0) -> float:
    """Seconds one wait may take: bounded by what the runner has left, never below a floor."""
    left = ctx.time_left()
    return max(15.0, min(cap, (left if left is not None else cap) - 20.0))


def _gone(fn, *codes: str):
    """A cleanup that treats only the resource's own not-found codes as already deleted."""

    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return undo


def _execution_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-j2s-")
    doc = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(doc),
        Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _retire(ctx, sfn, machines: list) -> None:
    """Delete every machine, then wait until none describes, so the role outlives them all."""
    for arn in machines:
        try:
            sfn.delete_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
                raise
    deadline = time.monotonic() + _wait_budget(ctx, 240.0)
    for arn in machines:
        while True:
            try:
                sfn.describe_state_machine(stateMachineArn=arn)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
                    raise
                break
            if time.monotonic() > deadline:
                raise AssertionError("a deleted state machine is still describable")
            time.sleep(2)


def _machine(ctx, sfn, role: str, params: dict, machines: list) -> str:
    """A two-state machine: 'Build' evaluates ``params``, then 'Keep' passes its result on."""
    definition = {"StartAt": "Build", "States": {
        "Build": {"Type": "Pass", "Parameters": params, "Next": "Keep"},
        "Keep": {"Type": "Pass", "End": True}}}
    name = ctx.unique_name("sim2real-j2s-sm-")
    for attempt in range(8):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role,
                tags=[{"key": "sim2real", "value": CHECK}])["stateMachineArn"]
        except ClientError as exc:
            # A just-created role can take a few seconds before Step Functions may assume it.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
            continue
        machines.append(arn)
        return arn
    raise AssertionError("unreachable")


def _execute(ctx, sfn, machine: str, payload: dict) -> dict:
    """Start one execution and return its terminal DescribeExecution."""
    ex = sfn.start_execution(stateMachineArn=machine, input=json.dumps(payload))["executionArn"]

    def _halt(a=ex) -> None:
        if sfn.describe_execution(executionArn=a)["status"] == "RUNNING":
            sfn.stop_execution(executionArn=a)

    ctx.on_cleanup(_gone(_halt, "ExecutionDoesNotExist"))
    deadline = time.monotonic() + _wait_budget(ctx)
    while True:
        desc = sfn.describe_execution(executionArn=ex)
        if desc["status"] in _DONE:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still {desc['status']!r} when its wait ran out")
        time.sleep(1)


def _events(sfn, ex: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=ex)
    return [e for page in pages for e in page["events"]]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """States.JsonToString accepts a string, number, boolean, null, array or object operand, literal
    or by path, and returns each as compact JSON text that parses back to that value.
    """
    sfn = ctx.client("stepfunctions")
    role = _execution_role(ctx)
    machines: list = []
    ctx.on_cleanup(lambda: _retire(ctx, sfn, machines))
    params = {f"{k}.$": f"States.JsonToString({operand})" for k, (operand, _) in _OPERANDS.items()}
    machine = _machine(ctx, sfn, role, params, machines)
    payload = {"quoted": _OPERANDS["quoted"][1], "record": _OPERANDS["record"][1]}

    desc = _execute(ctx, sfn, machine, payload)
    assert desc["status"] == "SUCCEEDED", (
        f"JsonToString over every JSON type should succeed, got {desc['status']!r} "
        f"error={desc.get('error')!r} cause={desc.get('cause')!r}")
    out = json.loads(desc["output"])
    assert sorted(out) == sorted(_OPERANDS), f"output fields should be {sorted(_OPERANDS)!r}, got {out!r}"
    for key, (operand, value) in _OPERANDS.items():
        text = out[key]
        assert isinstance(text, str), f"JsonToString({operand}) should be a string, got {text!r}"
        assert json.loads(text) == value, (
            f"JsonToString({operand}) should parse back to {value!r}, got text {text!r}")
    for key in ("text", "whole", "flag", "nothing", "built", "quoted"):
        compact = json.dumps(_OPERANDS[key][1], separators=(",", ":"))
        assert out[key] == compact, (
            f"JsonToString({_OPERANDS[key][0]}) should be the compact text {compact!r}, "
            f"got {out[key]!r}")
    # Member order is not graded, but types are: false must stay false, never 0.
    record = out["record"]
    canonical = json.dumps(_OPERANDS["record"][1], separators=(",", ":"), sort_keys=True)
    assert json.dumps(json.loads(record), separators=(",", ":"), sort_keys=True) == canonical, (
        f"JsonToString($.record) should serialise {canonical!r} type for type, got {record!r}")
    assert not any(c.isspace() for c in record), (
        f"JsonToString($.record) should be compact text with no whitespace, got {record!r}")

    exited = [e["stateExitedEventDetails"] for e in _events(sfn, desc["executionArn"])
              if e["type"] == "PassStateExited"]
    built = [json.loads(x["output"]) for x in exited if x["name"] == "Build"]
    assert built == [out], f"history's 'Build' output should equal the execution output, got {built!r}"
    _retire(ctx, sfn, machines)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
