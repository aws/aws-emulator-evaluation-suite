"""parallel-branch-failed-catch-refuses-the-stopped-sibling-worker."""
from __future__ import annotations

import json
import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "parallel-branch-failed-catch-refuses-the-stopped-sibling-worker"
GROUP = "error-handling"
SERVICES = ["stepfunctions"]

_TRUST_STATES = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})


def _definition(settle_arn: str, audit_arn: str) -> str:
    def one_task(name: str, resource: str) -> dict:
        return {"StartAt": name,
                "States": {name: {"Type": "Task", "Resource": resource, "TimeoutSeconds": 90,
                                  "End": True}}}

    return json.dumps({
        "StartAt": "Fork",
        "States": {
            "Fork": {
                "Type": "Parallel",
                "Branches": [one_task("Settle", settle_arn), one_task("Audit", audit_arn)],
                "ResultPath": "$.joined",
                "Catch": [
                    {"ErrorEquals": ["States.BranchFailed"], "ResultPath": "$.branchFault",
                     "Next": "OnBranchFailed"},
                    {"ErrorEquals": ["States.ALL"], "ResultPath": "$.anyFault",
                     "Next": "OnAnything"},
                ],
                "Next": "Joined",
            },
            "OnBranchFailed": {"Type": "Pass", "Result": "branch-failed", "ResultPath": "$.via",
                               "End": True},
            "OnAnything": {"Type": "Pass", "Result": "anything", "ResultPath": "$.via",
                           "End": True},
            "Joined": {"Type": "Pass", "Result": "joined", "ResultPath": "$.via", "End": True},
        },
    })


def _arn_shaped(ctx, arn: str, kind: str, name: str) -> None:
    """Assert ``arn`` is the documented ARN of this account's ``kind`` resource ``name``."""
    pattern = rf"arn:aws[a-z-]*:states:{re.escape(ctx.region)}:{ctx.account}:{kind}:{re.escape(name)}"
    assert re.fullmatch(pattern, arn or ""), (
        f"the {kind} ARN was not arn:<partition>:states:<region>:<account>:{kind}:<name> "
        f"(length {len(arn or '')})"
    )


def _teardown(undo, *not_found: str):
    """A cleanup that tolerates only the resource's own not-found codes and raises the rest."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call) -> tuple:
    """``(code, message)`` of the error ``call`` raises; a success raises instead."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _budget(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(20.0, min(cap_s, left - 60.0))


def _drop_machine(sfn, arn: str, budget_s: float) -> None:
    """Delete the machine and read it to not-found before its activities and role are removed."""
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
            raise AssertionError(f"state machine still readable {budget_s:.0f}s after delete")
        time.sleep(2)


def _claim(sfn, activity_arn: str) -> str:
    """Long-poll an activity for the one task the execution schedules on it."""
    for _ in range(3):
        token = sfn.get_activity_task(activityArn=activity_arn, workerName="ledger").get(
            "taskToken")
        if token:
            return token
    raise AssertionError("no task was scheduled on a branch's activity")


def _terminal(sfn, ctx, execution_arn: str) -> dict:
    deadline = time.monotonic() + _budget(ctx, 120.0)
    while True:
        desc = sfn.describe_execution(executionArn=execution_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError("execution still RUNNING at its deadline")
        time.sleep(1)


def _event_types(sfn, execution_arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=execution_arn)
    return [ev["type"] for page in pages for ev in page["events"]]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A worker-reported States.BranchFailed in one branch is taken by the Parallel's Catch naming
    it, which stops the sibling: that worker's later SendTaskSuccess is refused and never joined,
    while a worker-reported near name falls to States.ALL.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/state-parallel.html
    """
    sfn = ctx.client("stepfunctions", config=Config(read_timeout=75))
    iam = ctx.client("iam")

    role = ctx.unique_name("sim2real-brf-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_TRUST_STATES,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    settle_name = ctx.unique_name("sim2real-brf-s-")
    settle_arn = sfn.create_activity(
        name=settle_name, tags=[{"key": "sim2real", "value": CHECK}],
    )["activityArn"]
    ctx.on_cleanup(_teardown(lambda: sfn.delete_activity(activityArn=settle_arn),
                             "ActivityDoesNotExist"))
    _arn_shaped(ctx, settle_arn, "activity", settle_name)
    audit_name = ctx.unique_name("sim2real-brf-a-")
    audit_arn = sfn.create_activity(
        name=audit_name, tags=[{"key": "sim2real", "value": CHECK}],
    )["activityArn"]
    ctx.on_cleanup(_teardown(lambda: sfn.delete_activity(activityArn=audit_arn),
                             "ActivityDoesNotExist"))
    _arn_shaped(ctx, audit_arn, "activity", audit_name)

    machine_name = ctx.unique_name("sim2real-brf-")
    machine = None
    for attempt in range(10):
        try:
            machine = sfn.create_state_machine(
                name=machine_name, roleArn=role_arn,
                definition=_definition(settle_arn, audit_arn),
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # The service principal cannot assume a role IAM created moments ago.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    ctx.on_cleanup(_teardown(lambda: _drop_machine(sfn, machine, 40.0),
                             "StateMachineDoesNotExist"))
    _arn_shaped(ctx, machine, "stateMachine", machine_name)

    # Control: both workers succeed, so the Parallel joins both outputs in branch order.
    ok = sfn.start_execution(stateMachineArn=machine, input=json.dumps({"batch": 1}))
    sfn.send_task_success(taskToken=_claim(sfn, audit_arn), output=json.dumps({"audited": 1}))
    sfn.send_task_success(taskToken=_claim(sfn, settle_arn), output=json.dumps({"posted": 1}))
    joined = _terminal(sfn, ctx, ok["executionArn"])
    assert joined["status"] == "SUCCEEDED", (
        f"the control execution ended {joined['status']!r} error={joined.get('error')!r}"
    )
    out = json.loads(joined["output"])
    assert out == {"batch": 1, "joined": [{"posted": 1}, {"audited": 1}], "via": "joined"}, (
        f"a clean Parallel should store both branch outputs in order at $.joined, got {out!r}"
    )

    # The settle worker reports States.BranchFailed while the audit worker still holds its task.
    named = sfn.start_execution(stateMachineArn=machine, input=json.dumps({"batch": 2}))
    held = _claim(sfn, audit_arn)
    sfn.send_task_failure(taskToken=_claim(sfn, settle_arn), error="States.BranchFailed",
                          cause="ledger branch could not settle batch 2")
    caught = _terminal(sfn, ctx, named["executionArn"])
    assert caught["status"] == "SUCCEEDED", (
        f"the Parallel's Catch should absorb the branch failure; execution ended "
        f"{caught['status']!r} error={caught.get('error')!r}"
    )
    expected = {
        "batch": 2,
        "branchFault": {"Error": "States.BranchFailed",
                        "Cause": "ledger branch could not settle batch 2"},
        "via": "branch-failed",
    }
    out = json.loads(caught["output"])
    assert out == expected, (
        f"the States.BranchFailed catcher should hold Error and Cause at $.branchFault, got {out!r}"
    )

    code, message = _refusal(lambda: sfn.send_task_success(taskToken=held,
                                                           output=json.dumps({"audited": 2})))
    timed_out = (r"Task Timed Out: 'arn:aws[a-z-]*:states:[a-z0-9-]+:\d{12}"
                 r":activity:[A-Za-z0-9_-]+'")
    assert code == "TaskTimedOut", (
        f"a worker reporting on a branch the failed Parallel stopped should get TaskTimedOut; "
        f"got code {code!r}"
    )
    tail = f":activity:{audit_name}'"
    assert message.startswith("Task Timed Out: 'arn:aws") and message.endswith(tail), (
        f"the TaskTimedOut message should quote the audit activity's ARN; got a "
        f"{len(message)}-character message"
    )
    assert re.fullmatch(timed_out, message), (
        f"the TaskTimedOut message should name an activity ARN of the documented shape; got a "
        f"{len(message)}-character message"
    )

    types = _event_types(sfn, named["executionArn"])
    assert types.count("ActivitySucceeded") == 0, (
        f"the stopped audit task must not record a success; history had "
        f"{types.count('ActivitySucceeded')} ActivitySucceeded event(s)"
    )
    assert types.count("ActivityFailed") == 1 and types.count("ParallelStateFailed") == 1, (
        f"history should show one ActivityFailed and one ParallelStateFailed; counts were "
        f"{types.count('ActivityFailed')} and {types.count('ParallelStateFailed')}"
    )
    again = json.loads(sfn.describe_execution(executionArn=named["executionArn"])["output"])
    assert again == expected, f"the refused late result changed the output to {again!r}"

    # Legal neighbour: the same suffix under a custom prefix is not States.BranchFailed.
    near = sfn.start_execution(stateMachineArn=machine, input=json.dumps({"batch": 3}))
    sfn.send_task_success(taskToken=_claim(sfn, audit_arn), output=json.dumps({"audited": 3}))
    sfn.send_task_failure(taskToken=_claim(sfn, settle_arn), error="Ledger.BranchFailed",
                          cause="ledger branch could not settle batch 3")
    fell = _terminal(sfn, ctx, near["executionArn"])
    assert fell["status"] == "SUCCEEDED", (
        f"States.ALL should take the near name; execution ended {fell['status']!r}"
    )
    out = json.loads(fell["output"])
    assert out == {
        "batch": 3,
        "anyFault": {"Error": "Ledger.BranchFailed",
                     "Cause": "ledger branch could not settle batch 3"},
        "via": "anything",
    }, f"the near name should pass the named catcher and land at $.anyFault, got {out!r}"

    _drop_machine(sfn, machine, _budget(ctx, 180.0))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
