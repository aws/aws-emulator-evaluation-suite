"""jsonata-parse-decodes-escapes-into-a-navigable-value."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-parse-decodes-escapes-into-a-navigable-value"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_DELETE_WAIT_S = 900.0

_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})

# JSON text written by hand so every escape form JSON defines reaches $parse undecoded.
_TEXT = (
    '{"city":"Z\\u00fcrich","smile":"\\ud83d\\ude00","said":"she said \\"go\\"",'
    '"slash":"a\\/b\\\\c","tabbed":"x\\ty","lines":"one\\ntwo",'
    '"parts":[{"sku":"p-1","qty":2},{"sku":"p-2","qty":5}],"hundred":1e2,"half":-0.5}'
)
_SCALAR_TEXT = '"\\u00e9t\\u00e9"'

_EXPR = (
    "{% ( $d := $parse($states.input.text); {"
    " 'city': $d.city, 'smile': $d.smile, 'smileLength': $length($d.smile),"
    " 'said': $d.said, 'slash': $d.slash, 'tabbed': $d.tabbed, 'lines': $d.lines,"
    " 'secondSku': $d.parts[1].sku, 'totalQty': $sum($d.parts.qty),"
    " 'hundred': $d.hundred, 'half': $d.half,"
    " 'scalar': $parse($states.input.scalar), 'scalarType': $type($parse($states.input.scalar))"
    " } ) %}"
)

_DEFINITION = {
    "QueryLanguage": "JSONata",
    "StartAt": "Decode",
    "States": {"Decode": {"Type": "Pass", "Output": _EXPR, "End": True}},
}


def _wait_s(ctx, cap_s: float = 120.0) -> float:
    """How long one wait may run: at most ``cap_s``, and inside what the runner leaves."""
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 30.0))


def _undo(fn, *gone: str):
    """A cleanup that runs ``fn``; it returns quietly only on the resource's own not-found codes."""

    def run_it() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_it


def _drop_machine(ctx, sfn, arn: str, cap_s: float = 45.0) -> None:
    """Delete the machine and read it until it is not found, so its role is removed after it."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + _wait_s(ctx, cap_s)
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("the state machine still describes after its delete")
        time.sleep(2)


def _drop_role(sfn, iam, role: str, machines: list) -> None:
    """Delete the role only once none of ``machines`` still describes; otherwise raise, keeping it."""
    for arn in machines:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                continue
            raise
        raise AssertionError("a state machine using the role still describes, so the role is kept")
    iam.delete_role(RoleName=role)


def _make_machine(sfn, name: str, role_arn: str) -> str:
    """Create the machine; IAM can refuse a role this new until it has propagated."""
    for attempt in range(10):
        try:
            return sfn.create_state_machine(
                name=name, definition=json.dumps(_DEFINITION), roleArn=role_arn,
                type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    raise AssertionError("unreachable")


def _finish(ctx, sfn, machine_arn: str, name: str, payload: dict) -> dict:
    """Start one execution on ``payload`` and describe it until it is no longer RUNNING."""
    started = sfn.start_execution(
        stateMachineArn=machine_arn, input=json.dumps(payload))["executionArn"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:states:[a-z0-9-]+:\d{{12}}:execution:{re.escape(name)}:[0-9a-f-]{{36}}",
        started,
    ), f"StartExecution returned an execution ARN of unexpected form: {started!r}"
    deadline = time.monotonic() + _wait_s(ctx)
    while True:
        desc = sfn.describe_execution(executionArn=started)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"the execution was still RUNNING after {_wait_s(ctx)}s")
        time.sleep(1)


@tags("axis:happy-path", "cap:c3", "cap:c7", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """$parse decodes every JSON escape (\\u, surrogate pair, quote, solidus, backslash, tab,
    newline) and exponent numbers, and its result is navigable by path, index and $sum.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")

    role = ctx.unique_name("sim2real-sfn-parse-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    machines: list = []
    ctx.on_cleanup(_undo(lambda: _drop_role(sfn, iam, role, machines), "NoSuchEntity"))

    name = ctx.unique_name("sim2real-sfn-parse-")
    machine = _make_machine(sfn, name, role_arn)
    machines.append(machine)
    ctx.on_cleanup(_undo(lambda: _drop_machine(ctx, sfn, machine), "StateMachineDoesNotExist"))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:states:[a-z0-9-]+:\d{{12}}:stateMachine:{re.escape(name)}", machine
    ), f"CreateStateMachine returned an ARN of unexpected form: {machine!r}"

    desc = _finish(ctx, sfn, machine, name, {"text": _TEXT, "scalar": _SCALAR_TEXT})
    assert desc["status"] == "SUCCEEDED", (
        f"the execution ended {desc['status']!r}: {desc.get('error')!r} {desc.get('cause')!r}"
    )
    out = json.loads(desc["output"])
    want = {
        "city": "Zürich",
        "smile": "\U0001F600",
        "smileLength": 1,
        "said": 'she said "go"',
        "slash": "a/b\\c",
        "tabbed": "x\ty",
        "lines": "one\ntwo",
        "secondSku": "p-2",
        "totalQty": 7,
        "hundred": 100,
        "half": -0.5,
        "scalar": "été",
        "scalarType": "string",
    }
    wrong = {k: (out.get(k), v) for k, v in want.items() if out.get(k) != v}
    assert not wrong, f"decoded values that differ, (got, want): {wrong!r}"
    assert set(out) == set(want), f"output keys {sorted(out)!r}, expected {sorted(want)!r}"

    # A STANDARD machine can stay DELETING for minutes; the role must outlive it.
    _drop_machine(ctx, sfn, machine, _DELETE_WAIT_S)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
