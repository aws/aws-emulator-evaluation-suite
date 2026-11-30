"""jsonata-count-empty-singleton-nested-and-unicode-arrays."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-count-empty-singleton-nested-and-unicode-arrays"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_INPUT = {
    "none": [],
    "single": ["only"],
    "pairs": [[1, 2], [3, 4], [5]],
    "scripts": ["é", "\U0001f600", "漢字", "á"],
    "word": "naïve",
}

# key -> (expression, expected): a non-array counts as one item, a missing value as zero,
# a nested array counts its outer elements and a string element counts once however long.
_CASES = {
    "emptyInput": ("$count($states.input.none)", 0),
    "emptyLiteral": ("$count([])", 0),
    "oneElement": ("$count($states.input.single)", 1),
    "nestedOuter": ("$count($states.input.pairs)", 3),
    "unicodeElements": ("$count($states.input.scripts)", 4),
    "scalarString": ("$count($states.input.word)", 1),
    "scalarZero": ("$count(0)", 1),
    "missingField": ("$count($states.input.absent)", 0),
    "filteredToNone": ("$count($states.input.scripts[$ = 'z'])", 0),
}

_DEFINITION = {
    "QueryLanguage": "JSONata",
    "StartAt": "Tally",
    "States": {
        "Tally": {
            "Type": "Pass",
            "Output": {name: "{% " + expr + " %}" for name, (expr, _) in _CASES.items()},
            "End": True,
        }
    },
}


def _undo(call, absent_code):
    """Teardown wrapper: ``absent_code`` means already gone, any other error propagates."""

    def apply() -> None:
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != absent_code:
                raise

    return apply


def _assumable_role(ctx, iam):
    role = ctx.unique_name("sim2real-sfn-count-")
    trust = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Action": "sts:AssumeRole", "Effect": "Allow",
                       "Principal": {"Service": "states.amazonaws.com"}}],
    })
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=trust,
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    return arn


def _make_machine(ctx, sfn, role_arn):
    """Create the tally machine, retrying AccessDenied while the role propagates."""
    label = ctx.unique_name("sim2real-sfn-count-")
    tries = 0
    while True:
        try:
            arn = sfn.create_state_machine(
                name=label, roleArn=role_arn, type="STANDARD",
                definition=json.dumps(_DEFINITION), tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            tries += 1
            if exc.response["Error"]["Code"] != "AccessDeniedException" or tries >= 10:
                raise
            time.sleep(min(2.5 * tries, 15.0))
    ctx.on_cleanup(_undo(lambda a=arn: sfn.delete_state_machine(stateMachineArn=a),
                         "StateMachineDoesNotExist"))
    return arn


def _terminal(ctx, sfn, machine, payload):
    exec_arn = sfn.start_execution(stateMachineArn=machine,
                                   input=json.dumps(payload, ensure_ascii=False))["executionArn"]
    span = max(20.0, min(120.0, (ctx.time_left() or 200.0) - 90.0))
    end = time.monotonic() + span
    while True:
        state = sfn.describe_execution(executionArn=exec_arn)
        if state["status"] != "RUNNING":
            return state
        if time.monotonic() > end:
            raise AssertionError(f"execution not finished after {span:.0f}s")
        time.sleep(1)


def _retire(ctx, sfn, machine):
    """Delete the machine; once DescribeStateMachine refuses it, return that refusal."""
    sfn.delete_state_machine(stateMachineArn=machine)
    span = max(30.0, min(300.0, (ctx.time_left() or 300.0) - 30.0))
    end = time.monotonic() + span
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=machine)
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        if time.monotonic() > end:
            raise AssertionError(f"state machine still describable {span:.0f}s after delete")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """$count gives 0 for an empty array, a missing field or an empty filter, 1 for a scalar, and
    counts outer elements of a nested array and multi-byte string elements once each.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    sfn = ctx.client("stepfunctions")
    machine = _make_machine(ctx, sfn, _assumable_role(ctx, ctx.client("iam")))

    done = _terminal(ctx, sfn, machine, _INPUT)
    assert done["status"] == "SUCCEEDED", (
        f"execution ended {done['status']!r}: {done.get('error')!r} {done.get('cause')!r}"
    )
    counted = json.loads(done["output"])
    expected = {name: value for name, (_, value) in _CASES.items()}
    diff = {n: (counted.get(n, "<absent>"), v) for n, v in expected.items()
            if counted.get(n, "<absent>") != v}
    assert not diff, f"$count answers that differ, as (got, expected): {diff!r}"
    assert set(counted) == set(expected), (
        f"output keys {sorted(counted)!r}, expected {sorted(expected)!r}"
    )

    gone = _retire(ctx, sfn, machine)
    code, message = gone
    assert (
        code == "StateMachineDoesNotExist"
        and message.startswith("State Machine Does Not Exist: '")
        and message.endswith(f":{machine.rsplit(':', 1)[-1]}'")
    ), (
        f"after delete, DescribeStateMachine answered {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
