"""sdk-task-merged-state-output-over-payload-quota-escapes-catcher-naming-data-limit-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sdk-task-merged-state-output-over-payload-quota-escapes-catcher-naming-data-limit-rejected"
GROUP = "error-handling"
SERVICES = ["stepfunctions"]

_LIMIT = "States.DataLimitExceeded"
#: The described machine's padding and the execution input's carried field: each alone fits the
#: 256 KiB payload quota, and the Task result merged into the large input does not.
_RESULT_PAD = 150_000
_SMALL_CARRY = 1_000
_LARGE_CARRY = 150_000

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


def _merger(narrow: bool) -> str:
    """A Task merging the whole describe result of $.target into its input at $.described;
    ``narrow`` adds an OutputPath keeping only the described name."""
    describe = {
        "Type": "Task",
        "Resource": "arn:aws:states:::aws-sdk:sfn:describeStateMachine",
        "Parameters": {"StateMachineArn.$": "$.target"},
        "ResultPath": "$.described",
        "Catch": [{"ErrorEquals": [_LIMIT], "ResultPath": "$.limit", "Next": "Handled"}],
        "Next": "Done",
    }
    if narrow:
        describe["OutputPath"] = "$.described.Name"
    return json.dumps({
        "StartAt": "Describe",
        "States": {
            "Describe": describe,
            "Handled": {"Type": "Pass", "End": True},
            "Done": {"Type": "Pass", "Parameters": {"route": "described",
                                                    "name.$": "$.described.Name" if not narrow
                                                    else "$"},
                     "End": True},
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


def _run(ctx, sfn, machine_arn: str, payload: dict) -> tuple[str, dict]:
    """Start one execution and poll it to a terminal status."""
    arn = sfn.start_execution(stateMachineArn=machine_arn,
                              input=json.dumps(payload))["executionArn"]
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
    """A Task whose ResultPath merge puts its state output over the 256 KiB quota fails the
    execution with States.DataLimitExceeded past a Catch naming it; OutputPath under it succeeds.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/service-quotas.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")

    role = ctx.unique_name("sim2real-sfn-dlm-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=_TRUST,
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    target_name = ctx.unique_name("sim2real-sfn-dlm-t-")
    target_ref = f"arn:aws:states:{ctx.region}:{ctx.account}:stateMachine:{target_name}"
    iam.put_role_policy(RoleName=role, PolicyName="describe-target", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "states:DescribeStateMachine",
                       "Resource": target_ref}],
    }))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="describe-target"),
        "NoSuchEntity"))

    target_arn = _machine(ctx, sfn, role_arn, target_name, _padded(_RESULT_PAD))
    merger = _machine(ctx, sfn, role_arn, ctx.unique_name("sim2real-sfn-dlm-m-"), _merger(False))
    narrower = _machine(ctx, sfn, role_arn, ctx.unique_name("sim2real-sfn-dlm-o-"), _merger(True))
    small = {"target": target_arn, "carry": "c" * _SMALL_CARRY}
    large = {"target": target_arn, "carry": "c" * _LARGE_CARRY}

    # Legal neighbour: the same result merged into a small input fits the quota.
    # The role's trust and policy may still be propagating, so a failed run is repeated, bounded.
    for attempt in range(10):
        _, fits = _run(ctx, sfn, merger, small)
        if fits["status"] == "SUCCEEDED" or attempt == 9:
            break
        time.sleep(min(2.0 * (attempt + 1), 8.0))  # poll-interval: IAM policy propagation
    assert fits["status"] == "SUCCEEDED", (
        f"a small input ended {fits['status']!r}: {fits.get('error')!r} {fits.get('cause')!r}")
    assert json.loads(fits["output"]) == {"route": "described", "name": target_name}, (
        f"small-input output was {fits.get('output')!r}")

    # The subject: the merged state output is over the quota, and the execution fails with
    # States.DataLimitExceeded without entering the handler of the Catch that names it.
    missed_arn, missed = _run(ctx, sfn, merger, large)
    assert (missed["status"], missed.get("error"), missed.get("cause")) == (
        "FAILED", _LIMIT, "The state/task 'Describe' returned a result with a size exceeding the "
        "maximum number of bytes service limit."), (
        f"an over-quota state output ended {missed['status']!r} {missed.get('error')!r} "
        f"{missed.get('cause')!r}")
    assert "output" not in missed, f"the failed execution produced output {missed.get('output')!r}"
    entered = _entered(sfn, missed_arn)
    assert entered == ["Describe"], f"over-quota run entered {entered!r}; Handled must not run"

    # The quota applies to the state output after OutputPath: the same over-quota merge narrowed
    # to the described name leaves the state well under it, and the Task succeeds.
    narrowed_arn, narrowed = _run(ctx, sfn, narrower, large)
    assert (narrowed["status"], json.loads(narrowed.get("output") or "{}")) == (
        "SUCCEEDED", {"route": "described", "name": target_name}), (
        f"an OutputPath-narrowed merge ended {narrowed['status']!r} {narrowed.get('error')!r} "
        f"{narrowed.get('output')!r}")
    entered = _entered(sfn, narrowed_arn)
    assert entered == ["Describe", "Done"], f"narrowed run entered {entered!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
