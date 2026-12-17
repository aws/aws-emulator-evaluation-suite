"""jsonata-now-empty-and-unicode-pictures-format-the-live-instant."""
from __future__ import annotations

import json
import re
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-now-empty-and-unicode-pictures-format-the-live-instant"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_DELETE_WAIT_S = 900.0

_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})

# One expression evaluation, so every $now() call in it reads the same instant.
_EXPR = (
    "{% ( $i := $now(); {"
    " 'iso': $i,"
    " 'blank': $now(''),"
    " 'han': $now('[Y0001]年[M01]月[D01]日 [H01]時'),"
    " 'astral': $now('\U0001F552[H01]:[m01]\U0001F552'),"
    " 'tokyo': $now('[D01]·[H01]:[m01]', '+0900')"
    " } ) %}"
)

_DEFINITION = {
    "QueryLanguage": "JSONata",
    "StartAt": "Stamp",
    "States": {"Stamp": {"Type": "Pass", "Output": _EXPR, "End": True}},
}

_ISO = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$")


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
                name=name, definition=json.dumps(_DEFINITION, ensure_ascii=False),
                roleArn=role_arn, type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    raise AssertionError("unreachable")


def _finish(ctx, sfn, machine_arn: str, name: str) -> dict:
    """Start one execution and describe it until it is no longer RUNNING."""
    started = sfn.start_execution(stateMachineArn=machine_arn, input="{}")["executionArn"]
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


@tags("axis:happy-path", "cap:c3", "cap:c4", "cap:c7", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """JSONata $now with an empty picture yields the empty string, and pictures holding CJK or
    astral-plane literal text, with or without a +0900 offset, format the same instant as $now().

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")

    role = ctx.unique_name("sim2real-sfn-now-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    machines: list = []
    ctx.on_cleanup(_undo(lambda: _drop_role(sfn, iam, role, machines), "NoSuchEntity"))

    name = ctx.unique_name("sim2real-sfn-now-")
    machine = _make_machine(sfn, name, role_arn)
    machines.append(machine)
    ctx.on_cleanup(_undo(lambda: _drop_machine(ctx, sfn, machine), "StateMachineDoesNotExist"))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:states:[a-z0-9-]+:\d{{12}}:stateMachine:{re.escape(name)}", machine
    ), f"CreateStateMachine returned an ARN of unexpected form: {machine!r}"

    desc = _finish(ctx, sfn, machine, name)
    assert desc["status"] == "SUCCEEDED", (
        f"the execution ended {desc['status']!r}: {desc.get('error')!r} {desc.get('cause')!r}"
    )
    out = json.loads(desc["output"])
    assert set(out) == {"iso", "blank", "han", "astral", "tokyo"}, f"output keys: {sorted(out)!r}"

    iso = out["iso"]
    assert isinstance(iso, str) and _ISO.fullmatch(iso), f"$now() gave {iso!r}"
    instant = datetime.strptime(iso, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
    low = desc["startDate"] - timedelta(seconds=5)
    high = desc["stopDate"] + timedelta(seconds=5)
    assert low <= instant <= high, (
        f"$now() gave {iso!r}, outside the execution's {desc['startDate'].isoformat()} to "
        f"{desc['stopDate'].isoformat()}"
    )

    assert out["blank"] == "", f"$now('') gave {out['blank']!r}, expected the empty string"

    want_han = instant.strftime("%Y年%m月%d日 %H時")
    assert out["han"] == want_han, f"the CJK picture gave {out['han']!r}, expected {want_han!r}"

    clock = "\U0001F552"
    want_astral = f"{clock}{instant:%H:%M}{clock}"
    assert out["astral"] == want_astral, (
        f"the astral-plane picture gave {out['astral']!r}, expected {want_astral!r}"
    )

    shifted = instant + timedelta(hours=9)
    want_tokyo = f"{shifted:%d}·{shifted:%H:%M}"
    assert out["tokyo"] == want_tokyo, (
        f"the +0900 picture gave {out['tokyo']!r}, expected {want_tokyo!r} for {iso!r}"
    )

    # A STANDARD machine can stay DELETING for minutes; the role must outlive it.
    _drop_machine(ctx, sfn, machine, _DELETE_WAIT_S)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
