"""jsonata-merge-combines-objects-with-the-later-key-winning."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-merge-combines-objects-with-the-later-key-winning"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_DELETE_WAIT_S = 420

def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _teardown(undo, *not_found):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _states_role(ctx) -> str:
    """A role only the Step Functions principal may assume; the Pass-only machine needs no grant."""
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-sfn-merge-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "states.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    created = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda n=role_name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return created["Role"]["Arn"]


def _gone(sfn, arn: str) -> None:
    """Delete the machine and wait until DescribeStateMachine no longer finds it, so its role
    outlives it; a STANDARD machine can stay DELETING for minutes."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + _DELETE_WAIT_S
    pause = 2.0
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine still described {_DELETE_WAIT_S}s after its delete")
        time.sleep(pause)
        pause = min(pause * 2, 15.0)


def _standard_machine(ctx, sfn, definition: dict) -> str:
    """Create a STANDARD machine, retrying while the new role is not yet assumable."""
    role_arn = _states_role(ctx)
    name = ctx.unique_name("sim2real-sfn-merge-")
    pause = 1.0
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn, type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # IAM exposes no readiness signal for a fresh role's trust policy.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 8.0)
    ctx.on_cleanup(_teardown(lambda a=arn: _gone(sfn, a), "StateMachineDoesNotExist"))
    return arn


def _finished(ctx, sfn, machine_arn: str, payload: dict) -> dict:
    """Start one execution with ``payload`` and return DescribeExecution once it leaves RUNNING."""
    started = sfn.start_execution(
        stateMachineArn=machine_arn, name=ctx.unique_name("run-"), input=json.dumps(payload),
    )
    deadline = time.monotonic() + max(15.0, _time_left(ctx) - 60)
    while True:
        seen = sfn.describe_execution(executionArn=started["executionArn"])
        if seen["status"] != "RUNNING":
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING at the deadline: {seen!r}")
        time.sleep(1)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """JSONata $merge folds an array of objects into one: a later object's key replaces an earlier
    one whole (no deep merge), a null value is kept, and a one-object array is that object.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    sfn = ctx.client("stepfunctions")
    definition = {
        "QueryLanguage": "JSONata",
        "StartAt": "FoldProfiles",
        "States": {"FoldProfiles": {
            "Type": "Pass",
            "Output": {
                "merged": "{% $merge($states.input.layers) %}",
                "lone": "{% $merge([$states.input.layers[0]]) %}",
            },
            "End": True,
        }},
    }
    machine = _standard_machine(ctx, sfn, definition)

    layers = [
        {"tier": "basic", "limits": {"cpu": 1, "disk": 10}, "zone": "west"},
        {"limits": {"cpu": 4}, "owner": None},
        {"tier": "gold", "seats": 3},
    ]
    done = _finished(ctx, sfn, machine, {"layers": layers})
    assert done["status"] == "SUCCEEDED", (
        f"$merge of an array of objects must evaluate, got {done['status']!r} "
        f"cause={done.get('cause')!r}"
    )
    out = json.loads(done["output"])
    expected = {"tier": "gold", "limits": {"cpu": 4}, "zone": "west", "owner": None, "seats": 3}
    assert out.get("merged") == expected, f"$merge gave {out.get('merged')!r}, expected {expected!r}"
    assert out.get("lone") == layers[0], (
        f"$merge of a one-object array gave {out.get('lone')!r}, expected {layers[0]!r}"
    )
    assert json.loads(done["input"]) == {"layers": layers}, (
        f"$merge mutated the execution input: {done['input']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
