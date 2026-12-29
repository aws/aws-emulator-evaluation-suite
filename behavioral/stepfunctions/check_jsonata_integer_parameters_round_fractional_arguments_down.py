"""jsonata-integer-parameters-round-fractional-arguments-down."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-integer-parameters-round-fractional-arguments-down"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_ASSUME_BY_STATES = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})
_FIELDS = {
    "seedSevenPointNine": "$random(7.9)",
    "seedSeven": "$random(7)",
    "seedSevenPointOne": "$random(7.1)",
    "seedEight": "$random(8)",
    "chunkTwoPointNine": "$partition([1, 2, 3, 4, 5], 2.9)",
    "chunkOnePointFive": "$partition([1, 2, 3], 1.5)",
}


def _undo_unless_gone(undo, gone_code: str):
    """A cleanup that runs ``undo``; only ``gone_code`` means the resource was already deleted."""

    def cleanup() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != gone_code:
                raise

    return cleanup


def _await_gone(sfn, machines: list) -> None:
    """Poll until every deleted machine stops describing, so the role is removed only after."""
    # A STANDARD machine can read DELETING for minutes after DeleteStateMachine returns.
    deadline = time.monotonic() + 270.0
    pause = 2.0
    waiting = list(machines)
    while waiting:
        still = []
        for arn in waiting:
            try:
                sfn.describe_state_machine(stateMachineArn=arn)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
                    raise
                continue
            still.append(arn)
        waiting = still
        if not waiting:
            return
        if time.monotonic() > deadline:
            raise AssertionError(
                f"{len(waiting)} state machine(s) still described 270 s after their delete"
            )
        time.sleep(pause)
        pause = min(pause * 2, 15.0)


def _states_role(ctx, sfn):
    """A role Step Functions may assume, with no permissions, and the list of its machines.

    The role is deleted last, after every machine in the list has gone.
    """
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfn-floor-role-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=_ASSUME_BY_STATES,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo_unless_gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    machines: list = []
    ctx.on_cleanup(lambda: _await_gone(sfn, machines))
    return arn, machines


def _machine(ctx, sfn, role: tuple, definition: dict) -> str:
    """A STANDARD machine for ``definition``, retried while the new role propagates."""
    role_arn, machines = role
    for attempt in range(8):
        try:
            arn = sfn.create_state_machine(
                name=ctx.unique_name("sim2real-sfn-floor-"), definition=json.dumps(definition),
                roleArn=role_arn, type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            # A just-created role is refused as not assumable until IAM propagates it.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 12))
            continue
        machines.append(arn)
        ctx.on_cleanup(_undo_unless_gone(
            lambda a=arn: sfn.delete_state_machine(stateMachineArn=a), "StateMachineDoesNotExist"))
        return arn
    raise AssertionError("state machine was never created")


def _settle(ctx, sfn, machine_arn: str, payload: dict):
    """Start one execution, poll it to a terminal status, and return it with its event types."""
    execution = sfn.start_execution(stateMachineArn=machine_arn, input=json.dumps(payload))
    left = ctx.time_left()
    give_up = time.monotonic() + (120.0 if left is None else max(10.0, min(120.0, left - 45.0)))
    while True:
        desc = sfn.describe_execution(executionArn=execution["executionArn"])
        if desc["status"] != "RUNNING":
            break
        assert time.monotonic() < give_up, f"execution still RUNNING: {desc['status']!r}"
        time.sleep(1)
    kinds, token = [], None
    while True:
        page = sfn.get_execution_history(
            executionArn=execution["executionArn"], **({"nextToken": token} if token else {}))
        kinds += [event["type"] for event in page["events"]]
        token = page.get("nextToken")
        if not token:
            return desc, kinds


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Step Functions JSONata functions taking an integer round a fractional argument down:
    $random(7.9) and $random(7.1) repeat $random(7), and $partition with 2.9 makes chunks of 2.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    sfn = ctx.client("stepfunctions")
    role = _states_role(ctx, sfn)
    definition = {
        "QueryLanguage": "JSONata",
        "StartAt": "Floor",
        "States": {"Floor": {
            "Type": "Pass",
            "Output": {key: "{% " + expr + " %}" for key, expr in _FIELDS.items()},
            "End": True,
        }},
    }
    machine_arn = _machine(ctx, sfn, role, definition)

    outputs = []
    for _ in range(2):
        desc, _ = _settle(ctx, sfn, machine_arn, {})
        assert desc["status"] == "SUCCEEDED", (
            f"the execution ended {desc['status']!r}: error={desc.get('error')!r} "
            f"cause={desc.get('cause')!r}"
        )
        outputs.append(json.loads(desc["output"]))
    first, second = outputs

    assert set(first) == set(_FIELDS), f"output keys were {sorted(first)!r}"
    for key in ("seedSevenPointNine", "seedSeven", "seedSevenPointOne", "seedEight"):
        value = first[key]
        assert isinstance(value, float) and 0 <= value < 1, f"{_FIELDS[key]} gave {value!r}"
    assert first["seedSevenPointNine"] == first["seedSeven"], (
        f"$random(7.9) gave {first['seedSevenPointNine']!r}, $random(7) {first['seedSeven']!r}"
    )
    assert first["seedSevenPointOne"] == first["seedSeven"], (
        f"$random(7.1) gave {first['seedSevenPointOne']!r}, $random(7) {first['seedSeven']!r}"
    )
    # A seed that rounds to another integer draws from another sequence.
    assert first["seedEight"] != first["seedSeven"], (
        f"$random(8) and $random(7) both gave {first['seedSeven']!r}"
    )
    assert first["chunkTwoPointNine"] == [[1, 2], [3, 4], [5]], (
        f"$partition([1, 2, 3, 4, 5], 2.9) gave {first['chunkTwoPointNine']!r}"
    )
    assert first["chunkOnePointFive"] == [[1], [2], [3]], (
        f"$partition([1, 2, 3], 1.5) gave {first['chunkOnePointFive']!r}"
    )
    assert second == first, f"a second execution gave {second!r}, the first {first!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
