"""jsonata-keys-function-edges-empty-single-union-and-unicode."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-keys-function-edges-empty-single-union-and-unicode"
GROUP = "jsonata_functions"
SERVICES = ["stepfunctions"]

_ASSUME = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "states.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}

_PAYLOAD = {
    "empty": {},
    "single": {"ключ": 1},
    "many": {"café": 1, "日本": 2, "z": 3},
    "rows": [{"a": 1}, {"a": 2, "b": 3}],
    "text": "plain",
}

_MACHINE = {
    "QueryLanguage": "JSONata",
    "StartAt": "ListKeys",
    "States": {
        "ListKeys": {
            "Type": "Pass",
            "Output": {
                "emptyDefined": "{% $exists($keys($states.input.empty)) %}",
                "emptyCount": "{% $count($keys($states.input.empty)) %}",
                "singleBare": "{% $keys($states.input.single) %}",
                "singleWrapped": "{% [$keys($states.input.single)] %}",
                "many": "{% $keys($states.input.many) %}",
                "rows": "{% $keys($states.input.rows) %}",
                "textDefined": "{% $exists($keys($states.input.text)) %}",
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
    """A cleanup that runs ``undo`` and raises unless the error says the resource is gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone_codes:
                return
            raise

    return call


def _wait_machine_gone(sfn, arn, budget_s):
    """Delete the machine and poll until it is gone or idle in DELETING, before its role goes."""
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
            raise AssertionError(f"state machine still present {budget_s:.0f}s after its delete")
        time.sleep(2)


def _stop_if_running(sfn, arn):
    if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=arn)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """JSONata $keys yields no value for an empty object or a string, unwraps a single key to a
    bare string, returns unicode keys intact and the distinct union over an array of objects.
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")

    role = ctx.unique_name("sim2real-keysfn-role-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(_ASSUME),
        Description="sim2real execution role for a Pass-only state machine",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    # A new role can be refused for a few seconds while IAM propagates it; retry only that.
    machine_arn = None
    for attempt in range(10):
        try:
            machine_arn = sfn.create_state_machine(
                name=ctx.unique_name("sim2real-keysfn-"),
                definition=json.dumps(_MACHINE),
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
            lambda arn=machine_arn: _wait_machine_gone(sfn, arn, max(10.0, _time_left(ctx) - 20)),
            "StateMachineDoesNotExist",
        )
    )

    exec_arn = sfn.start_execution(
        stateMachineArn=machine_arn,
        name=ctx.unique_name("sim2real-keysfn-run-"),
        input=json.dumps(_PAYLOAD, ensure_ascii=False),
    )["executionArn"]
    ctx.on_cleanup(
        _teardown(lambda arn=exec_arn: _stop_if_running(sfn, arn), "ExecutionDoesNotExist")
    )

    deadline = time.monotonic() + max(15.0, min(120.0, _time_left(ctx) - 60))
    while True:
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] != "RUNNING":
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING at its deadline: {desc['status']!r}")
        time.sleep(1)

    assert desc["status"] == "SUCCEEDED", (
        f"execution ended {desc['status']!r} with error {desc.get('error')!r}, "
        f"cause {desc.get('cause')!r}"
    )
    out = json.loads(desc["output"])

    assert out["emptyDefined"] is False, (
        f"$exists($keys({{}})) was {out['emptyDefined']!r}; an empty object has no keys to return"
    )
    assert out["emptyCount"] == 0, f"$count($keys({{}})) was {out['emptyCount']!r}, expected 0"
    assert out["singleBare"] == "ключ", (
        f"$keys of a one-key object gave {out['singleBare']!r}; a singleton is the bare key"
    )
    assert out["singleWrapped"] == ["ключ"], (
        f"[$keys(...)] of a one-key object gave {out['singleWrapped']!r}, expected ['ключ']"
    )
    assert isinstance(out["many"], list) and sorted(out["many"]) == sorted(_PAYLOAD["many"]), (
        f"$keys of a three-key object with unicode names gave {out['many']!r}"
    )
    assert isinstance(out["rows"], list) and sorted(out["rows"]) == ["a", "b"], (
        f"$keys over an array of objects gave {out['rows']!r}, expected the distinct union a, b"
    )
    assert out["textDefined"] is False, (
        f"$exists($keys('plain')) was {out['textDefined']!r}; a string has no keys"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
