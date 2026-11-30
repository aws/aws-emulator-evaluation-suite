"""jsonata-uppercase-function-edges-empty-absent-and-unicode."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-uppercase-function-edges-empty-absent-and-unicode"
GROUP = "jsonata_functions"
SERVICES = ["stepfunctions"]

_TRUST_STATES = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "states.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}

_WORDS = {
    "blank": "",
    "latin": "Grüße, señor",
    "sharp": "ß",
    "cjk": "日本 abc",
    "emoji": "ok👍",
}

_DEFINITION = {
    "QueryLanguage": "JSONata",
    "StartAt": "Shout",
    "States": {
        "Shout": {
            "Type": "Pass",
            "Output": {
                "blank": "{% $uppercase($states.input.blank) %}",
                "latin": "{% $uppercase($states.input.latin) %}",
                "sharpLength": "{% $length($uppercase($states.input.sharp)) %}",
                "cjk": "{% $uppercase($states.input.cjk) %}",
                "emoji": "{% $uppercase($states.input.emoji) %}",
                "absentDefined": "{% $exists($uppercase($states.input.nothing)) %}",
            },
            "End": True,
        }
    },
}


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _teardown(undo, *gone_codes):
    """Run ``undo`` as a cleanup; only the resource's own not-found codes are swallowed."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone_codes:
                return
            raise

    return call


def _delete_machine_and_wait(sfn, arn, budget_s):
    """Delete, then poll until the machine is gone or idle in DELETING, before its role goes."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + budget_s
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        # A DELETING machine whose executions have all completed runs nothing as its role.
        running = sfn.list_executions(
            stateMachineArn=arn, statusFilter="RUNNING", maxResults=1
        )["executions"]
        if status == "DELETING" and not running:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine not gone {budget_s:.0f}s after its delete")
        time.sleep(2)


def _stop_unless_done(sfn, arn):
    if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=arn)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """JSONata $uppercase keeps an empty string empty, yields nothing for an absent value, maps
    accented letters and expands ß to SS, and leaves CJK and emoji code points unchanged.
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")

    role_name = ctx.unique_name("sim2real-upperfn-role-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(_TRUST_STATES),
        Description="sim2real role for a state machine of Pass states",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    # IAM propagation of the new role has no readable signal; retry its refusal a bounded number
    # of times.
    sm_arn = None
    for attempt in range(10):
        try:
            sm_arn = sfn.create_state_machine(
                name=ctx.unique_name("sim2real-upperfn-"),
                definition=json.dumps(_DEFINITION),
                roleArn=role_arn,
                type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    ctx.on_cleanup(
        _teardown(
            lambda arn=sm_arn: _delete_machine_and_wait(sfn, arn, max(10.0, _time_left(ctx) - 20)),
            "StateMachineDoesNotExist",
        )
    )

    run_arn = sfn.start_execution(
        stateMachineArn=sm_arn,
        name=ctx.unique_name("sim2real-upperfn-run-"),
        input=json.dumps(_WORDS, ensure_ascii=False),
    )["executionArn"]
    ctx.on_cleanup(
        _teardown(lambda arn=run_arn: _stop_unless_done(sfn, arn), "ExecutionDoesNotExist")
    )

    deadline = time.monotonic() + max(15.0, min(120.0, _time_left(ctx) - 60))
    while True:
        desc = sfn.describe_execution(executionArn=run_arn)
        if desc["status"] != "RUNNING":
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"execution not terminal by its deadline: {desc['status']!r}")
        time.sleep(1)

    assert desc["status"] == "SUCCEEDED", (
        f"execution ended {desc['status']!r}: error {desc.get('error')!r}, "
        f"cause {desc.get('cause')!r}"
    )
    got = json.loads(desc["output"])

    assert got["blank"] == "", f"$uppercase('') returned {got['blank']!r}, expected ''"
    assert got["latin"] == "GRÜSSE, SEÑOR", (
        f"$uppercase({_WORDS['latin']!r}) returned {got['latin']!r}, expected 'GRÜSSE, SEÑOR'"
    )
    assert got["sharpLength"] == 2, (
        f"$length($uppercase('ß')) was {got['sharpLength']!r}; ß uppercases to the two letters SS"
    )
    assert got["cjk"] == "日本 ABC", (
        f"$uppercase({_WORDS['cjk']!r}) returned {got['cjk']!r}, expected '日本 ABC'"
    )
    assert got["emoji"] == "OK👍", (
        f"$uppercase({_WORDS['emoji']!r}) returned {got['emoji']!r}, expected 'OK👍'"
    )
    assert got["absentDefined"] is False, (
        f"$exists($uppercase(<absent>)) was {got['absentDefined']!r}; an absent argument yields "
        "no value"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
