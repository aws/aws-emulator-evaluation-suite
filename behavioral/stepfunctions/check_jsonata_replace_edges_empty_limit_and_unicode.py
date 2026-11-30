"""jsonata-replace-edges-empty-limit-and-unicode."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-replace-edges-empty-limit-and-unicode"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_INPUT = {
    "blank": "",
    "triple": "aaa",
    "accented": "h\u00e9llo w\u00f6rld",
    "emoji": "a\U0001F600b\U0001F600c",
}
_DEFINITION = {
    "QueryLanguage": "JSONata",
    "StartAt": "Rewrite",
    "States": {
        "Rewrite": {
            "Type": "Pass",
            "Output": {
                "blankSubject": "{% $replace($states.input.blank, 'a', 'b') %}",
                "limitZero": "{% $replace($states.input.triple, 'a', 'b', 0) %}",
                "limitOne": "{% $replace($states.input.triple, 'a', 'b', 1) %}",
                "unlimited": "{% $replace($states.input.triple, 'a', 'b') %}",
                "deleted": "{% $replace($states.input.triple, 'a', '') %}",
                "accented": "{% $replace($states.input.accented, '\u00f6', 'o') %}",
                "emoji": "{% $replace($states.input.emoji, '\U0001F600', '-') %}",
                "emojiLength": "{% $length($replace($states.input.emoji, 'b', '')) %}",
            },
            "End": True,
        },
    },
}


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _ignore_missing(undo, *codes):
    """Cleanup that treats only the listed not-found codes as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return call


def _wait_until_deleted(sfn, arn: str, budget_s: float = 45.0) -> None:
    """Delete a state machine and read it back until AWS no longer knows it."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + budget_s
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine still readable {budget_s:.0f} s after its delete")
        time.sleep(2)


def _execution_role(ctx) -> str:
    """A role Step Functions may assume; Pass states need no permissions."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfn-repl-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "states.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    role = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]
    ctx.on_cleanup(_ignore_missing(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return role["Arn"]


def _state_machine(ctx, sfn, role_arn: str) -> str:
    """Create the machine, retrying while the new role is not yet assumable."""
    name = ctx.unique_name("sim2real-sfn-repl-")
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(_DEFINITION), roleArn=role_arn,
                type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_ignore_missing(lambda a=arn: _wait_until_deleted(sfn, a),
                                   "StateMachineDoesNotExist"))
    return arn


def _finish(ctx, sfn, machine_arn: str, payload) -> dict:
    """Start one execution and poll DescribeExecution until it leaves RUNNING."""
    execution_arn = sfn.start_execution(
        stateMachineArn=machine_arn, input=json.dumps(payload),
    )["executionArn"]
    deadline = time.monotonic() + max(15.0, min(120.0, _time_left(ctx) - 60.0))
    while True:
        described = sfn.describe_execution(executionArn=execution_arn)
        if described["status"] != "RUNNING":
            return described
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING at its deadline: {described!r}")
        time.sleep(1)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """$replace in a JSONata Pass state handles an empty subject, a limit of zero and one, an
    empty replacement and non-ASCII patterns, counting characters by code point.
    """
    sfn = ctx.client("stepfunctions")
    machine = _state_machine(ctx, sfn, _execution_role(ctx))

    done = _finish(ctx, sfn, machine, _INPUT)
    assert done["status"] == "SUCCEEDED", (
        f"the $replace execution ended {done['status']!r}: {done.get('error')!r} "
        f"{done.get('cause')!r}"
    )
    got = json.loads(done["output"])
    triple, emoji = _INPUT["triple"], _INPUT["emoji"]
    expected = {
        "blankSubject": "",
        "limitZero": triple,
        "limitOne": triple.replace("a", "b", 1),
        "unlimited": triple.replace("a", "b"),
        "deleted": "",
        "accented": _INPUT["accented"].replace("\u00f6", "o"),
        "emoji": emoji.replace("\U0001F600", "-"),
        "emojiLength": len(emoji.replace("b", "")),
    }
    for key, want in expected.items():
        assert key in got, f"$replace output lacks {key!r}: {got!r}"
        assert got[key] == want, f"{key}: $replace gave {got[key]!r}, expected {want!r}"
    assert set(got) == set(expected), f"unexpected output keys {sorted(set(got) - set(expected))!r}"

    # The role outlives the machine: wait for the delete here, where the check's budget allows it.
    _wait_until_deleted(sfn, machine, budget_s=max(30.0, _time_left(ctx) - 90.0))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
