"""list-map-runs-next-token-over-length-bound-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-map-runs-next-token-over-length-bound-rejected"
GROUP = "pagination"
SERVICES = ["stepfunctions"]

_TOKEN_MAX = 1024

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"}, "Action": "sts:AssumeRole"}
    ],
}


def _gone(undo, *missing: str):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return call


def _wait_machine_deleted(sfn, arn: str) -> None:
    """Delete the machine and poll until it is gone or DELETING; every execution is terminal by
    then, so nothing assumes its role once this returns."""
    _gone(lambda: sfn.delete_state_machine(stateMachineArn=arn), "StateMachineDoesNotExist")()
    deadline = time.monotonic() + 60
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn).get("status")
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if status == "DELETING":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine still {status!r} 60 s after its delete")
        time.sleep(2)


def _execution_role(ctx, iam, machine: str) -> str:
    """A role Step Functions assumes, allowed to start and manage the machine's child runs."""
    role = ctx.unique_name("sim2real-lmr-tlen-role-")
    arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    prefix = f"arn:{arn.split(':')[1]}:states:{ctx.region}:{ctx.account}"
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "states:StartExecution",
             "Resource": f"{prefix}:stateMachine:{machine}"},
            {"Effect": "Allow", "Action": ["states:DescribeExecution", "states:StopExecution"],
             "Resource": [f"{prefix}:execution:{machine}/*", f"{prefix}:execution:{machine}:*"]},
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="children", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_gone(lambda: iam.delete_role_policy(RoleName=role, PolicyName="children"),
                         "NoSuchEntity"))
    # IAM offers no signal that an inline policy is in force; the execution retry covers the rest.
    time.sleep(10)  # fixed-wait: IAM propagation of the execution role's inline policy
    return arn


def _definition() -> str:
    """Two Distributed Map states in sequence, each over the input's items."""

    def stage(state: str, nxt: str | None) -> dict:
        body = {
            "Type": "Map", "ItemsPath": "$.items", "ResultPath": None,
            "ItemProcessor": {
                "ProcessorConfig": {"Mode": "DISTRIBUTED", "ExecutionType": "STANDARD"},
                "StartAt": f"{state}Item", "States": {f"{state}Item": {"Type": "Pass", "End": True}},
            },
        }
        body.update({"Next": nxt} if nxt else {"End": True})
        return body

    return json.dumps({"StartAt": "First", "States": {"First": stage("First", "Second"),
                                                      "Second": stage("Second", None)}})


def _create_machine(sfn, machine: str, role_arn: str) -> str:
    """CreateStateMachine, retried while the new role is not yet assumable by the service."""
    for attempt in range(10):
        try:
            return sfn.create_state_machine(
                name=machine, definition=_definition(), roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _stop_if_running(sfn, arn: str) -> None:
    if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=arn)


def _succeeded_execution(ctx, sfn, machine_arn: str) -> str:
    """Start executions until one succeeds; a first run may fail while the role policy propagates."""
    last = None
    for attempt in range(6):
        arn = sfn.start_execution(stateMachineArn=machine_arn, name=ctx.unique_name("x-"),
                                  input=json.dumps({"items": ["a", "b"]}))["executionArn"]
        ctx.on_cleanup(lambda a=arn: _stop_if_running(sfn, a))
        deadline = time.monotonic() + 150
        while True:
            last = sfn.describe_execution(executionArn=arn)
            if last["status"] != "RUNNING":
                break
            if time.monotonic() > deadline:
                raise AssertionError("execution still RUNNING after 150 s")
            time.sleep(2)
        if last["status"] == "SUCCEEDED":
            return arn
        time.sleep(min(2 ** attempt, 10))
    raise AssertionError(
        f"no execution succeeded; the last ended {last['status']!r}: {last.get('error')!r}"
    )


def _all_runs(sfn, exec_arn: str) -> list:
    """The execution's Map Runs, polled until both stages appear."""
    deadline = time.monotonic() + 60
    while True:
        runs = sfn.list_map_runs(executionArn=exec_arn)["mapRuns"]
        if len(runs) >= 2 or time.monotonic() > deadline:
            return runs
        time.sleep(2)


def _refusal(fn):
    """``(code, message)`` that ``fn`` is refused with; an answer instead raises, quoting it."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """ListMapRuns refuses a 1025-character nextToken at length validation, judges a forged token
    at the 1024 limit as an invalid token, and its issued token still pages to the second run.

    Reference: https://docs.aws.amazon.com/step-functions/latest/apireference/API_ListMapRuns.html
    """
    sfn = ctx.client("stepfunctions")
    # The SDK checks the length locally; the bound under test is the service's own.
    unchecked = ctx.client("stepfunctions", config=Config(parameter_validation=False))
    iam = ctx.client("iam")
    machine = ctx.unique_name("sim2real-lmr-tlen-")
    role_arn = _execution_role(ctx, iam, machine)
    machine_arn = _create_machine(sfn, machine, role_arn)
    ctx.on_cleanup(lambda: _wait_machine_deleted(sfn, machine_arn))

    execution = _succeeded_execution(ctx, sfn, machine_arn)
    runs = {r["mapRunArn"] for r in _all_runs(sfn, execution)}
    assert len(runs) == 2, f"the execution should list 2 Map Runs, listed {len(runs)}"

    first = sfn.list_map_runs(executionArn=execution, maxResults=1)
    token = first.get("nextToken")
    assert token and 1 <= len(token) <= _TOKEN_MAX, (
        f"a one-run page of a two-run execution should carry a token of 1..{_TOKEN_MAX} "
        f"characters; present={bool(token)}, length={len(token or '')}"
    )

    over = "A" * (_TOKEN_MAX + 1)
    got = _refusal(lambda: unchecked.list_map_runs(executionArn=execution, maxResults=1, nextToken=over))
    assert got == (
        "ValidationException",
        f"1 validation error detected: Value '{over}' at 'nextToken' failed to satisfy "
        f"constraint: Member must have length less than or equal to {_TOKEN_MAX}",
    ), f"a {_TOKEN_MAX + 1}-character nextToken was answered {got!r}"

    at_limit = "A" * _TOKEN_MAX
    got = _refusal(lambda: unchecked.list_map_runs(executionArn=execution, maxResults=1, nextToken=at_limit))
    assert got == ("InvalidToken", "Invalid Token: 'Invalid token'"), (
        f"a forged {_TOKEN_MAX}-character nextToken was answered {got!r}"
    )

    rest = sfn.list_map_runs(executionArn=execution, maxResults=1, nextToken=token)
    paged = [r["mapRunArn"] for r in first["mapRuns"] + rest["mapRuns"]]
    assert sorted(paged) == sorted(runs), (
        f"after both refusals the issued token led to {len(rest['mapRuns'])} run(s); the two pages "
        f"covered {len(set(paged) & runs)} of the execution's 2"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
