"""jsonata-exists-true-for-null-zero-and-empty-false-for-missing."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-exists-true-for-null-zero-and-empty-false-for-missing"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_INPUT = {
    "zero": 0,
    "blank": "",
    "nothing": None,
    "noItems": [],
    "noKeys": {},
    "off": False,
    "glyphs": "é\U0001f600漢",
}

# Each probe is a separate expression; the expected value is what $exists documents for it.
_PROBES = {
    "zero": ("$exists($states.input.zero)", True),
    "blank": ("$exists($states.input.blank)", True),
    "nothing": ("$exists($states.input.nothing)", True),
    "noKeys": ("$exists($states.input.noKeys)", True),
    "noItems": ("$exists($states.input.noItems)", True),
    "oneItem": ("$exists([7])", True),
    "off": ("$exists($states.input.off)", True),
    "glyphs": ("$exists($states.input.glyphs)", True),
    "absentKey": ("$exists($states.input.notThere)", False),
    "filterMatchesNone": ("$exists([1, 2, 3][$ > 5])", False),
    "filterMatchesOne": ("$exists([1, 2, 3][$ > 2])", True),
    "literalZero": ("$exists(0)", True),
    "literalNull": ("$exists(null)", True),
}

_DEFINITION = {
    "QueryLanguage": "JSONata",
    "StartAt": "Probe",
    "States": {
        "Probe": {
            "Type": "Pass",
            "Output": {key: "{% " + expr + " %}" for key, (expr, _) in _PROBES.items()},
            "End": True,
        }
    },
}


def _cleanup_call(call, missing_code):
    """A teardown for ``call``; only ``missing_code`` is treated as already deleted."""

    def go() -> None:
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != missing_code:
                raise

    return go


def _states_role(ctx, iam):
    role_name = ctx.unique_name("sim2real-sfn-exists-")
    policy = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    })
    arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=policy,
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_cleanup_call(lambda n=role_name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _machine(ctx, sfn, role_arn):
    """The probe machine; AccessDenied is retried while the new role propagates."""
    machine_name = ctx.unique_name("sim2real-sfn-exists-")
    for tries in range(1, 11):
        try:
            arn = sfn.create_state_machine(
                name=machine_name, definition=json.dumps(_DEFINITION), roleArn=role_arn,
                type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or tries == 10:
                raise
            time.sleep(min(2.0 * tries, 14.0))
            continue
        ctx.on_cleanup(_cleanup_call(lambda a=arn: sfn.delete_state_machine(stateMachineArn=a),
                                     "StateMachineDoesNotExist"))
        return arn
    raise AssertionError("create_state_machine never returned")


def _execute(ctx, sfn, arn, payload):
    started = sfn.start_execution(stateMachineArn=arn, input=json.dumps(payload))
    wait_s = max(20.0, min(120.0, (ctx.time_left() or 200.0) - 90.0))
    until = time.monotonic() + wait_s
    while True:
        seen = sfn.describe_execution(executionArn=started["executionArn"])
        if seen["status"] != "RUNNING":
            return seen
        if time.monotonic() > until:
            raise AssertionError(f"execution still RUNNING after {wait_s:.0f}s")
        time.sleep(1)


def _delete_and_confirm(ctx, sfn, arn):
    """Delete ``arn`` and return the refusal DescribeStateMachine gives once it is gone."""
    sfn.delete_state_machine(stateMachineArn=arn)
    wait_s = max(30.0, min(300.0, (ctx.time_left() or 300.0) - 30.0))
    until = time.monotonic() + wait_s
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        if time.monotonic() > until:
            raise AssertionError(f"state machine still describable {wait_s:.0f}s after delete")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """$exists is true for any present value, including null, 0, false, "" and {}, and false only
    for a missing field or a filter that matches nothing.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    sfn = ctx.client("stepfunctions")
    arn = _machine(ctx, sfn, _states_role(ctx, ctx.client("iam")))

    result = _execute(ctx, sfn, arn, _INPUT)
    assert result["status"] == "SUCCEEDED", (
        f"execution ended {result['status']!r}: {result.get('error')!r} {result.get('cause')!r}"
    )
    got = json.loads(result["output"])
    want = {key: expected for key, (_, expected) in _PROBES.items()}
    wrong = {k: (got.get(k, "<absent>"), want[k]) for k in want if got.get(k, "<absent>") != want[k]}
    assert not wrong, f"$exists answers that differ, as (got, expected): {wrong!r}"
    assert set(got) == set(want), f"output keys {sorted(got)!r}, expected {sorted(want)!r}"

    gone = _delete_and_confirm(ctx, sfn, arn)
    code, message = gone
    assert (
        code == "StateMachineDoesNotExist"
        and message.startswith("State Machine Does Not Exist: '")
        and message.endswith(f":{arn.rsplit(':', 1)[-1]}'")
    ), (
        f"after delete, DescribeStateMachine answered {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
