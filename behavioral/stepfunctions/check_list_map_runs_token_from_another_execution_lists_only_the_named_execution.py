"""list-map-runs-token-from-another-execution-lists-only-the-named-execution."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-map-runs-token-from-another-execution-lists-only-the-named-execution"
GROUP = "pagination"
SERVICES = ["stepfunctions"]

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
    role = ctx.unique_name("sim2real-lmr-xtok-role-")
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


def _walk(sfn, exec_arn: str, token: str | None) -> list:
    """Every Map Run ARN from the page ``token`` leads to until no nextToken is issued."""
    seen = []
    for _ in range(6):
        kwargs = {"executionArn": exec_arn, "maxResults": 1}
        if token:
            kwargs["nextToken"] = token
        page = sfn.list_map_runs(**kwargs)
        stray = [r for r in page["mapRuns"] if r["executionArn"] != exec_arn]
        assert not stray, f"a page listed {len(stray)} Map Run(s) of an execution it was not asked for"
        seen += [r["mapRunArn"] for r in page["mapRuns"]]
        token = page.get("nextToken")
        if not token:
            return seen
    raise AssertionError(f"still issuing a nextToken after 6 one-run pages ({len(seen)} runs)")


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A nextToken that ListMapRuns issued for one execution, sent with another execution of the
    same machine, is answered with only that other execution's Map Runs, never the issuer's.

    Reference: https://docs.aws.amazon.com/step-functions/latest/apireference/API_ListMapRuns.html
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    machine = ctx.unique_name("sim2real-lmr-xtok-")
    role_arn = _execution_role(ctx, iam, machine)
    machine_arn = _create_machine(sfn, machine, role_arn)
    ctx.on_cleanup(lambda: _wait_machine_deleted(sfn, machine_arn))

    owner = _succeeded_execution(ctx, sfn, machine_arn)
    other = _succeeded_execution(ctx, sfn, machine_arn)
    owner_runs = {r["mapRunArn"] for r in _all_runs(sfn, owner)}
    other_runs = {r["mapRunArn"] for r in _all_runs(sfn, other)}
    assert len(owner_runs) == 2 and len(other_runs) == 2, (
        f"each execution should list 2 Map Runs; listed {len(owner_runs)} and {len(other_runs)}"
    )
    assert not owner_runs & other_runs, "the two executions list a Map Run in common"

    first = sfn.list_map_runs(executionArn=owner, maxResults=1)
    token = first.get("nextToken")
    assert isinstance(token, str) and 1 <= len(token) <= 1024 and len(first["mapRuns"]) == 1, (
        f"a one-run page of a two-run execution should carry a 1-1024 character nextToken; got "
        f"{len(first['mapRuns'])} run(s), token length={len(token) if isinstance(token, str) else None}"
    )

    borrowed = _walk(sfn, other, token)
    assert borrowed, "the borrowed token was answered with an empty listing of the named execution"
    assert not set(borrowed) & owner_runs, (
        f"the borrowed token listed {len(set(borrowed) & owner_runs)} of the issuing execution's runs"
    )
    assert set(borrowed) <= other_runs and len(borrowed) == len(set(borrowed)), (
        f"the borrowed token listed {len(borrowed)} run(s), {len(set(borrowed) - other_runs)} "
        f"outside the named execution, {len(borrowed) - len(set(borrowed))} repeated"
    )

    own = [first["mapRuns"][0]["mapRunArn"]] + _walk(sfn, owner, token)
    assert sorted(own) == sorted(owner_runs), (
        f"the token then paged its own execution to {len(own)} run(s), "
        f"{len(set(own) & owner_runs)} of its 2"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
