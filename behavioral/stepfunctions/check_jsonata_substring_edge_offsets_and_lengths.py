"""jsonata-substring-edge-offsets-and-lengths."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-substring-edge-offsets-and-lengths"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_WORD = "hello"
_ACCENTED = "héllo ü"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _limit(ctx, cap: float) -> float:
    """A wait derived from the remaining budget, with a floor."""
    left = ctx.time_left()
    return max(20.0, min(cap, (left if left is not None else cap) - 30.0))


def _delete_and_confirm(sfn, arn: str, budget_s: float) -> None:
    """Delete the machine and poll its describe until it reports not found."""
    sfn.delete_state_machine(stateMachineArn=arn)
    stop = time.monotonic() + budget_s
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError(f"state machine not gone {budget_s:.0f}s after the delete")
        time.sleep(2)


def _role_after_machines(iam, sfn, role: str, machines: list) -> None:
    """Delete the role only once no machine that uses it is still described, deleting or not."""
    for arn in machines:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                continue
            raise
        raise AssertionError("role kept: a state machine that uses it has not finished deleting")
    try:
        iam.delete_role(RoleName=role)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _reference(text: str, start: int, length: int | None = None) -> str:
    """The documented $substring rule: a negative start counts from the end, clamped at 0."""
    begin = max(len(text) + start, 0) if start < 0 else start
    if length is None:
        return text[begin:]
    return text[begin:begin + length] if length > 0 else ""


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """$substring returns the documented slice at its edges: an empty string, a zero or negative
    length, one character, a negative start, offsets past either end, and accented characters.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    role = ctx.unique_name("sim2real-sfn-sub-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    machines: list = []
    ctx.on_cleanup(lambda r=role, m=machines: _role_after_machines(iam, sfn, r, m))

    # (output key, input field, start, length or None)
    cells = [
        ("empty", "blank", 0, 2),
        ("zero_length", "word", 2, 0),
        ("negative_length", "word", 1, -1),
        ("one_char", "single", 0, 1),
        ("tail_from_negative", "word", -3, None),
        ("negative_past_start", "word", -10, 2),
        ("start_past_end", "word", 10, None),
        ("whole", "word", 0, None),
        ("accented", "accented", 1, 3),
        ("accented_tail", "accented", -1, None),
    ]
    payload = {"blank": "", "word": _WORD, "single": "x", "accented": _ACCENTED}
    output = {}
    for key, field, start, length in cells:
        args = f"$states.input.{field}, {start}" + ("" if length is None else f", {length}")
        output[key] = "{% $substring(" + args + ") %}"
    definition = {
        "QueryLanguage": "JSONata", "StartAt": "Slice",
        "States": {"Slice": {"Type": "Pass", "Output": output, "End": True}},
    }
    for attempt in range(10):
        try:
            sm_arn = sfn.create_state_machine(
                name=ctx.unique_name("sim2real-sfn-sub-"), definition=json.dumps(definition),
                roleArn=role_arn, type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # A new role is refused until IAM has propagated it.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    machines.append(sm_arn)
    ctx.on_cleanup(_teardown(
        lambda a=sm_arn: sfn.delete_state_machine(stateMachineArn=a), "StateMachineDoesNotExist"))

    ex_arn = sfn.start_execution(stateMachineArn=sm_arn, input=json.dumps(payload))["executionArn"]
    stop = time.monotonic() + _limit(ctx, 120.0)
    while True:
        desc = sfn.describe_execution(executionArn=ex_arn)
        if desc["status"] != "RUNNING":
            break
        if time.monotonic() > stop:
            raise AssertionError("execution still RUNNING at the deadline")
        time.sleep(1)
    assert desc["status"] == "SUCCEEDED", (
        f"execution ended {desc['status']!r}: {desc.get('error')!r} {desc.get('cause')!r}"
    )
    out = json.loads(desc["output"])
    assert set(out) == {c[0] for c in cells}, f"output keys were {sorted(out)!r}"
    for key, field, start, length in cells:
        want = _reference(payload[field], start, length)
        assert out[key] == want, (
            f"$substring({payload[field]!r}, {start}, {length}) gave {out[key]!r}, expected {want!r}"
        )

    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=ex_arn)
    exits = [e["stateExitedEventDetails"] for page in pages for e in page["events"]
             if e["type"] == "PassStateExited"]
    assert [x["name"] for x in exits] == ["Slice"], f"Pass exits in history: {exits!r}"
    assert json.loads(exits[0]["output"]) == out, (
        f"the state's recorded output {exits[0]['output']!r} differs from the execution output"
    )
    # Wait the delete out here, inside the check budget, so the role outlives the machine.
    _delete_and_confirm(sfn, sm_arn, _limit(ctx, 240.0))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
