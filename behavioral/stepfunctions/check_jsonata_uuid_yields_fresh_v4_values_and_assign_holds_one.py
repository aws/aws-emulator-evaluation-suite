"""jsonata-uuid-yields-fresh-v4-values-and-assign-holds-one."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-uuid-yields-fresh-v4-values-and-assign-holds-one"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_V4_SHAPE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
_STATES_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}


def _undo_unless_gone(undo, *gone_codes):
    """Cleanup wrapper: the resource's not-found codes mean done, anything else raises."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _wait_budget(ctx, cap_s: float, floor_s: float = 15.0) -> float:
    """A wait length from the runner's remaining time, capped and floored."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(floor_s, min(cap_s, left - 20.0))


def _delete_and_confirm(ctx, sfn, arn: str) -> None:
    """Delete the machine, then poll until it is gone or DELETING before its role goes."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
            return
        raise
    deadline = time.monotonic() + _wait_budget(ctx, 50.0, 10.0)
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        # Its executions are terminal, so a machine marked DELETING no longer uses its role.
        if status == "DELETING":
            return
        if time.monotonic() > deadline:
            raise AssertionError("deleted state machine is still readable")
        time.sleep(2)


def _make_machine(ctx, definition: dict) -> str:
    """Create a STANDARD machine with a permissionless role; retry while the role propagates."""
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    role = ctx.unique_name("sim2real-sfn-ids-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_STATES_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo_unless_gone(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    for attempt in range(8):
        try:
            arn = sfn.create_state_machine(
                name=ctx.unique_name("sim2real-sfn-ids-"), definition=json.dumps(definition),
                roleArn=role_arn, type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            # The role is refused as not assumable until IAM has propagated it.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 8))
            continue
        ctx.on_cleanup(lambda a=arn: _delete_and_confirm(ctx, sfn, a))
        return arn
    raise AssertionError("the new execution role was never accepted")


def _execute(ctx, sfn, machine_arn: str) -> tuple[dict, list]:
    """Run the machine once to a terminal status; return DescribeExecution and the history."""
    exec_arn = sfn.start_execution(
        stateMachineArn=machine_arn, name=ctx.unique_name("ids-"), input="{}",
    )["executionArn"]
    deadline = time.monotonic() + _wait_budget(ctx, 120.0)
    while True:
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] != "RUNNING":
            break
        if time.monotonic() > deadline:
            raise AssertionError("a two-Pass-state execution never left RUNNING")
        time.sleep(1)
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=exec_arn)
    return desc, [event for page in pages for event in page["events"]]


def _is_v4(value) -> bool:
    return isinstance(value, str) and _V4_SHAPE.fullmatch(value) is not None


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """JSONata $uuid() returns a new lowercase v4 UUID on every call, a one-element $map of it is a
    bare string, and a value stored by Assign stays the same when the next state reads it twice.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    sfn = ctx.client("stepfunctions")
    definition = {
        "QueryLanguage": "JSONata",
        "StartAt": "Mint",
        "States": {
            "Mint": {
                "Type": "Pass",
                "Assign": {"held": "{% $uuid() %}"},
                "Output": {
                    "first": "{% $uuid() %}",
                    "second": "{% $uuid() %}",
                    "width": "{% $length($uuid()) %}",
                    "five": "{% $map([1, 2, 3, 4, 5], function($n) { $uuid() }) %}",
                    "single": "{% $map([1], function($n) { $uuid() }) %}",
                },
                "Next": "Reread",
            },
            "Reread": {
                "Type": "Pass",
                "Output": {
                    "minted": "{% $states.input %}",
                    "heldA": "{% $held %}",
                    "heldB": "{% $held %}",
                },
                "End": True,
            },
        },
    }
    machine = _make_machine(ctx, definition)
    runs = [_execute(ctx, sfn, machine) for _ in range(2)]
    outputs = []
    for desc, events in runs:
        assert desc["status"] == "SUCCEEDED", (
            f"execution ended {desc['status']!r}: error={desc.get('error')!r} "
            f"cause={desc.get('cause')!r}"
        )
        out = json.loads(desc["output"])
        outputs.append(out)
        minted = out["minted"]
        assert minted["width"] == 36, f"$length($uuid()) was {minted['width']!r}, expected 36"
        assert isinstance(minted["single"], str), (
            f"a one-element $map of $uuid() gave {type(minted['single']).__name__} "
            f"{minted['single']!r}, expected a bare string"
        )
        assert isinstance(minted["five"], list) and len(minted["five"]) == 5, (
            f"a five-element $map of $uuid() gave {minted['five']!r}, expected a list of 5"
        )
        assert out["heldA"] == out["heldB"], "two reads of one assigned $uuid() value differed"
        exited = [e["stateExitedEventDetails"] for e in events if e["type"] == "PassStateExited"]
        assert [d["name"] for d in exited] == ["Mint", "Reread"], (
            f"exited states were {[d['name'] for d in exited]!r}, expected Mint then Reread"
        )
        assert json.loads(exited[0]["output"]) == minted, (
            "the history's Mint output differs from what the next state received as input"
        )

    values = []
    for out in outputs:
        minted = out["minted"]
        values += [minted["first"], minted["second"], minted["single"], out["heldA"]]
        values += minted["five"]
    malformed = [v for v in values if not _is_v4(v)]
    assert not malformed, f"{len(malformed)} value(s) are not lowercase v4 UUIDs: {malformed!r}"
    assert len(set(values)) == len(values), (
        f"{len(values)} $uuid() results across two executions hold only "
        f"{len(set(values))} distinct values"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
