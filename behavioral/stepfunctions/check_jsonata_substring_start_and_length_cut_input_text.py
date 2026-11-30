"""jsonata-substring-start-and-length-cut-input-text."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-substring-start-and-length-cut-input-text"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_STATES_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})

_DONE = ("SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED")


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _teardown(undo, *not_found):
    """Run ``undo()`` at cleanup; a failure other than ``not_found`` raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_machine_and_wait(sfn, arn, budget_s=45.0):
    """Delete the state machine, then poll until it is gone so its role outlives it."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
            return
        raise
    stop = time.monotonic() + budget_s
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError(f"state machine still {status!r} {budget_s:.0f} s after its delete")
        time.sleep(2)


def _workflow(ctx, sfn, definition):
    """Create a STANDARD state machine and the bare role it runs as."""
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-sfnsubstr-role-")
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=_STATES_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=role_name: iam.delete_role(RoleName=n), "NoSuchEntity"))

    attempt = 0
    while True:
        try:
            sm_arn = sfn.create_state_machine(
                name=ctx.unique_name("sim2real-sfnsubstr-"), definition=json.dumps(definition),
                roleArn=role_arn, type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            attempt += 1
            # The new role is not yet assumable by Step Functions; IAM exposes no ready signal.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt >= 10:
                raise
            time.sleep(min(1.5 * attempt, 10))
    ctx.on_cleanup(lambda a=sm_arn: _delete_machine_and_wait(sfn, a))
    return sm_arn


def _execute(ctx, sfn, sm_arn, doc):
    """StartExecution, then DescribeExecution until the run is no longer RUNNING."""
    arn = sfn.start_execution(
        stateMachineArn=sm_arn, name=ctx.unique_name("exec-"), input=json.dumps(doc),
    )["executionArn"]
    stop_at = time.monotonic() + max(20.0, _time_left(ctx) - 30.0)
    while True:
        seen = sfn.describe_execution(executionArn=arn)
        if seen["status"] in _DONE:
            return seen
        assert time.monotonic() < stop_at, f"execution never finished; last status {seen['status']!r}"
        time.sleep(1)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """$substring cuts input text by start and optional length: a negative start counts from the
    end, and a length that runs past the end of the text stops at the last character.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    sfn = ctx.client("stepfunctions")
    sm_arn = _workflow(ctx, sfn, {
        "QueryLanguage": "JSONata",
        "StartAt": "Cut",
        "States": {
            "Cut": {
                "Type": "Pass",
                "Output": {
                    "from": "{% $substring($states.input.text, $states.input.at) %}",
                    "span": "{% $substring($states.input.text, $states.input.at, 4) %}",
                    "back": "{% $substring($states.input.text, -3) %}",
                    "over": "{% $substring($states.input.text, $states.input.at, 999) %}",
                },
                "End": True,
            },
        },
    })

    text = "warehouse-north-07"
    at = 10
    seen = _execute(ctx, sfn, sm_arn, {"text": text, "at": at})
    assert seen["status"] == "SUCCEEDED", (
        f"execution ended {seen['status']!r}: error={seen.get('error')!r} cause={seen.get('cause')!r}"
    )
    got = json.loads(seen["output"])

    expected = {
        "from": text[at:],
        "span": text[at:at + 4],
        "back": text[-3:],
        "over": text[at:],
    }
    for key, want in expected.items():
        assert got.get(key) == want, f"{key}: $substring gave {got.get(key)!r}, expected {want!r}"
    # Deletion is asynchronous; wait here, where the budget allows it, until the machine is gone.
    _delete_machine_and_wait(sfn, sm_arn, max(30.0, _time_left(ctx) - 60.0))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
