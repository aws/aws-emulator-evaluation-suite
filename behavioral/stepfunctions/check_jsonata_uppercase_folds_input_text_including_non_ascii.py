"""jsonata-uppercase-folds-input-text-including-non-ascii."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-uppercase-folds-input-text-including-non-ascii"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_TERMINAL = frozenset({"SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED"})


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _teardown(undo, *not_found):
    """Cleanup wrapper: swallow only the resource's own not-found codes."""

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


def _role_for_states(ctx):
    """An IAM role Step Functions may assume, carrying no permissions."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfnupper-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                       "Principal": {"Service": "states.amazonaws.com"}}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _new_machine(ctx, sfn, role_arn, definition):
    tries = 0
    while True:
        try:
            arn = sfn.create_state_machine(
                name=ctx.unique_name("sim2real-sfnupper-"), definition=json.dumps(definition),
                roleArn=role_arn, type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            tries += 1
            # Role propagation: a fresh role is refused for a few seconds after CreateRole.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or tries >= 10:
                raise
            time.sleep(min(2.0 * tries, 10.0))
    ctx.on_cleanup(lambda a=arn: _delete_machine_and_wait(sfn, a))
    return arn


def _finished(ctx, sfn, machine_arn, body):
    """The DescribeExecution answer once the started execution reaches a terminal status."""
    execution = sfn.start_execution(
        stateMachineArn=machine_arn, name=ctx.unique_name("case-"), input=json.dumps(body),
    )["executionArn"]
    limit = time.monotonic() + max(20.0, _time_left(ctx) - 30.0)
    while True:
        answer = sfn.describe_execution(executionArn=execution)
        if answer["status"] in _TERMINAL:
            return answer
        if time.monotonic() >= limit:
            raise AssertionError(f"execution not terminal in time; status {answer['status']!r}")
        time.sleep(1)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """$uppercase folds every character of an input string, non-ASCII letters included, and
    leaves digits and punctuation alone; $lowercase, its neighbour, folds the other way.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    sfn = ctx.client("stepfunctions")
    machine = _new_machine(ctx, sfn, _role_for_states(ctx), {
        "QueryLanguage": "JSONata",
        "StartAt": "Fold",
        "States": {
            "Fold": {
                "Type": "Pass",
                "Output": {
                    "upper": "{% $uppercase($states.input.label) %}",
                    "lower": "{% $lowercase($states.input.label) %}",
                    "each": "{% $states.input.codes.$uppercase($) %}",
                },
                "End": True,
            },
        },
    })

    label = "Señor Zoë, dock 7-B!"
    codes = ["ab-1", "Cd-2", "éf-3"]
    answer = _finished(ctx, sfn, machine, {"label": label, "codes": codes})
    assert answer["status"] == "SUCCEEDED", (
        f"execution ended {answer['status']!r}: "
        f"error={answer.get('error')!r} cause={answer.get('cause')!r}"
    )
    result = json.loads(answer["output"])

    assert result.get("upper") == label.upper(), (
        f"$uppercase gave {result.get('upper')!r}, expected {label.upper()!r}"
    )
    assert result.get("lower") == label.lower(), (
        f"$lowercase gave {result.get('lower')!r}, expected {label.lower()!r}"
    )
    want_each = [c.upper() for c in codes]
    assert result.get("each") == want_each, (
        f"$uppercase mapped over an array gave {result.get('each')!r}, expected {want_each!r}"
    )
    # Deletion is asynchronous; wait here, where the budget allows it, until the machine is gone.
    _delete_machine_and_wait(sfn, machine, max(30.0, _time_left(ctx) - 60.0))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
