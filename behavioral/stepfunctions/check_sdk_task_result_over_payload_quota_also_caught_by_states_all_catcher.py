"""sdk-task-result-over-payload-quota-also-caught-by-states-all-catcher."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sdk-task-result-over-payload-quota-also-caught-by-states-all-catcher"
GROUP = "error-handling"
SERVICES = ["stepfunctions"]

_LIMIT = "States.DataLimitExceeded"
#: Character counts of the padding each described machine carries in its definition; the
#: payload quota is 256 KiB, so the first describe result fits and the second does not.
_UNDER_PAD = 120_000
_OVER_PAD = 300_000

_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_budget(ctx, floor_s: float = 30.0) -> float:
    """Seconds one wait may spend: the runner's remaining time less a teardown margin."""
    left = ctx.time_left()
    return max(floor_s, (left if left is not None else 240.0) - 60.0) / 3.0


def _padded(pad: int) -> str:
    """A one-state machine whose definition carries ``pad`` characters of padding."""
    return json.dumps({
        "StartAt": "Hold",
        "States": {"Hold": {"Type": "Pass", "Result": {"pad": "q" * pad}, "End": True}},
    })


def _reader(catcher: str) -> str:
    """A Task that describes the machine named in $.target, with one Catch on ``catcher``."""
    return json.dumps({
        "StartAt": "Describe",
        "States": {
            "Describe": {
                "Type": "Task",
                "Resource": "arn:aws:states:::aws-sdk:sfn:describeStateMachine",
                "Parameters": {"StateMachineArn.$": "$.target"},
                "ResultSelector": {"name.$": "$.Name"},
                "ResultPath": "$.described",
                "Catch": [{"ErrorEquals": [catcher], "ResultPath": "$.limit", "Next": "Handled"}],
                "Next": "Done",
            },
            "Handled": {"Type": "Pass", "Result": "handled", "ResultPath": "$.route", "End": True},
            "Done": {"Type": "Pass", "Result": "described", "ResultPath": "$.route", "End": True},
        },
    })


def _machine(ctx, sfn, role_arn: str, name: str, definition: str) -> str:
    """Create a STANDARD machine, retrying while the new role's trust propagates."""
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=definition, roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(1.5 * (attempt + 1), 8.0))  # poll-interval: IAM trust propagation
            continue
        ctx.on_cleanup(_teardown(lambda a=arn: _delete_machine(sfn, a), "StateMachineDoesNotExist"))
        return arn
    raise AssertionError("unreachable")


def _delete_machine(sfn, arn: str) -> None:
    """Delete a machine, then wait until it is gone or DELETING with no execution left running,
    so the role it runs under outlives every execution."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + 40.0
    while True:
        status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        running = sfn.list_executions(stateMachineArn=arn, statusFilter="RUNNING")["executions"]
        if status == "DELETING" and not running:
            return
        if time.monotonic() > deadline:
            raise AssertionError(
                f"machine still {status!r} with {len(running)} running at the deadline")
        time.sleep(1.0)


def _run(ctx, sfn, machine_arn: str, target_arn: str) -> tuple[str, dict]:
    """Start one execution and poll it to a terminal status."""
    arn = sfn.start_execution(stateMachineArn=machine_arn,
                              input=json.dumps({"target": target_arn}))["executionArn"]
    ctx.on_cleanup(_teardown(lambda: _stop_if_running(sfn, arn), "ExecutionDoesNotExist"))
    deadline = time.monotonic() + _wait_budget(ctx)
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] != "RUNNING":
            return arn, desc
        assert time.monotonic() < deadline, f"execution still RUNNING at the deadline: {desc!r}"
        time.sleep(1.0)


def _stop_if_running(sfn, arn: str) -> None:
    if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=arn, error="Teardown", cause="stopped at teardown")


def _entered(sfn, arn: str) -> list[str]:
    names = []
    for page in sfn.get_paginator("get_execution_history").paginate(executionArn=arn):
        names.extend(e["stateEnteredEventDetails"]["name"] for e in page["events"]
                     if "stateEnteredEventDetails" in e)
    return names


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A Task result over the 256 KiB payload quota raises States.DataLimitExceeded, and a Catch
    whose only error is States.ALL handles it, with the error and cause at its ResultPath.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/service-quotas.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")

    role = ctx.unique_name("sim2real-sfn-dle-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=_TRUST,
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    small_name = ctx.unique_name("sim2real-sfn-dle-s-")
    large_name = ctx.unique_name("sim2real-sfn-dle-l-")
    prefix = f"arn:aws:states:{ctx.region}:{ctx.account}:stateMachine:"
    iam.put_role_policy(RoleName=role, PolicyName="describe-targets", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "states:DescribeStateMachine",
                       "Resource": [prefix + small_name, prefix + large_name]}],
    }))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="describe-targets"),
        "NoSuchEntity"))

    small_arn = _machine(ctx, sfn, role_arn, small_name, _padded(_UNDER_PAD))
    large_arn = _machine(ctx, sfn, role_arn, large_name, _padded(_OVER_PAD))
    wildcard = _machine(ctx, sfn, role_arn, ctx.unique_name("sim2real-sfn-dle-w-"),
                        _reader("States.ALL"))

    # Legal neighbour: a describe result under the quota is selected and the Task succeeds. The
    # role's trust and inline policy may still be propagating, and States.ALL would catch that
    # denial, so the run is repeated, bounded, until the Task itself succeeds.
    for attempt in range(10):
        _, fits = _run(ctx, sfn, wildcard, small_arn)
        route = json.loads(fits.get("output") or "{}").get("route")
        if (fits["status"], route) == ("SUCCEEDED", "described") or attempt == 9:
            break
        time.sleep(min(2.0 * (attempt + 1), 8.0))  # poll-interval: IAM policy propagation
    assert fits["status"] == "SUCCEEDED", (
        f"an under-quota result ended {fits['status']!r}: {fits.get('error')!r} "
        f"{fits.get('cause')!r}")
    assert json.loads(fits["output"]) == {
        "target": small_arn, "described": {"name": small_name}, "route": "described"}, (
        f"under-quota output was {fits.get('output')!r}")

    # The subject: the over-quota result is caught by the catcher that names the error.
    caught_arn, caught = _run(ctx, sfn, wildcard, large_arn)
    assert caught["status"] == "SUCCEEDED", (
        f"a States.ALL Catch must handle an over-quota result; got {caught['status']!r} "
        f"{caught.get('error')!r} {caught.get('cause')!r}")
    out = json.loads(caught["output"])
    assert sorted(out) == ["limit", "route", "target"], f"handled output keys were {sorted(out)!r}"
    assert (out["target"], out["route"]) == (large_arn, "handled"), (
        f"handled output kept target/route {out.get('target') == large_arn!r}/{out['route']!r}")
    assert sorted(out["limit"]) == ["Cause", "Error"] and out["limit"]["Error"] == _LIMIT, (
        f"the catcher's ResultPath held {sorted(out['limit'])!r} with Error "
        f"{out['limit'].get('Error')!r}")
    assert out["limit"]["Cause"] == (
        "The state/task 'aws-sdk:sfn' returned a result with a size exceeding the maximum "
        "number of bytes service limit."), (
        f"the recorded Cause was {out['limit'].get('Cause')!r}")
    entered = _entered(sfn, caught_arn)
    assert entered == ["Describe", "Handled"], f"states entered {entered!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
