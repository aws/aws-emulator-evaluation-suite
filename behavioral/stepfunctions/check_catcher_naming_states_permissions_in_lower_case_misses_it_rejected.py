"""catcher-naming-states-permissions-in-lower-case-misses-it-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "catcher-naming-states-permissions-in-lower-case-misses-it-rejected"
GROUP = "error-handling"
SERVICES = ["stepfunctions"]

_RAISED = "States.Permissions"
_FOLDED = "states.permissions"
_CAUSE = "the reviewer role may not approve its own request"
_LABEL = [{"key": "sim2real", "value": "catch-case"}]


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


def _allow(ctx, spare_s: float, least_s: float) -> float:
    left = ctx.time_left()
    return max(least_s, (240.0 if left is None else left) - spare_s)


def _delete_machines(sfn, arns, wait_s: float) -> None:
    """Delete the state machines, then wait until none still describes, before their role goes."""
    for arn in arns:
        sfn.delete_state_machine(stateMachineArn=arn)
    stop_at = time.monotonic() + wait_s
    pending = list(arns)
    while pending:
        still = []
        for arn in pending:
            try:
                sfn.describe_state_machine(stateMachineArn=arn)
                still.append(arn)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
                    raise
        pending = still
        if not pending:
            return
        if time.monotonic() > stop_at:
            raise AssertionError(f"{len(pending)} deleted state machine(s) still described")
        time.sleep(2)


def _abort(sfn, arn: str) -> None:
    if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=arn)


def _role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-catchcase-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": "catch-case"}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _machine(ctx, sfn, role_arn: str, activity_arn: str, catch_name: str) -> str:
    definition = {
        "StartAt": "Approve",
        "States": {
            "Approve": {
                "Type": "Task",
                "Resource": activity_arn,
                "TimeoutSeconds": 180,
                "Catch": [{"ErrorEquals": [catch_name], "ResultPath": "$.refusal",
                           "Next": "Escalate"}],
                "End": True,
            },
            "Escalate": {"Type": "Pass", "Result": "escalated", "ResultPath": "$.route",
                         "End": True},
        },
    }
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=ctx.unique_name("sim2real-catchcase-sm-"), definition=json.dumps(definition),
                roleArn=role_arn, tags=_LABEL,
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # The new role is not assumable by Step Functions until it propagates.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda a=arn: _delete_machines(sfn, [a], 25.0),
                             "StateMachineDoesNotExist"))
    return arn


def _fail_one(ctx, sfn, worker, machine: str, activity_arn: str):
    """Start one execution, fail its activity task with States.Permissions, return its end."""
    request = ctx.unique_name("req-")
    arn = sfn.start_execution(stateMachineArn=machine,
                              input=json.dumps({"request": request}))["executionArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: _abort(sfn, a), "ExecutionDoesNotExist"))
    stop_at = time.monotonic() + _allow(ctx, 60.0, 30.0)
    while True:
        task = worker.get_activity_task(activityArn=activity_arn, workerName="approver")
        if task.get("taskToken"):
            break
        if time.monotonic() > stop_at:
            raise AssertionError("the activity handed out no task for the started execution")
    worker.send_task_failure(taskToken=task["taskToken"], error=_RAISED, cause=_CAUSE)
    stop_at = time.monotonic() + _allow(ctx, 30.0, 20.0)
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] != "RUNNING":
            break
        if time.monotonic() > stop_at:
            raise AssertionError("the execution did not finish after its task failed")
        time.sleep(1)
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=arn)
    return request, desc, [event for page in pages for event in page["events"]]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Error names match case-sensitively: a catcher naming states.permissions does not take a
    States.Permissions failure, which fails the execution, while the exact name takes it.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    """
    sfn = ctx.client("stepfunctions")
    worker = ctx.client("stepfunctions", config=Config(read_timeout=75))
    iam = ctx.client("iam")

    role_arn = _role(ctx, iam)
    activity_arn = sfn.create_activity(name=ctx.unique_name("sim2real-catchcase-act-"),
                                       tags=_LABEL)["activityArn"]
    ctx.on_cleanup(_teardown(lambda: sfn.delete_activity(activityArn=activity_arn),
                             "ActivityDoesNotExist"))
    exact = _machine(ctx, sfn, role_arn, activity_arn, _RAISED)
    folded = _machine(ctx, sfn, role_arn, activity_arn, _FOLDED)

    # The legal neighbour: the exact name takes the failure.
    request, caught, _ = _fail_one(ctx, sfn, worker, exact, activity_arn)
    assert caught["status"] == "SUCCEEDED", (
        f"a catcher naming {_RAISED} exactly should take it; got {caught['status']!r}"
    )
    want = {"request": request, "refusal": {"Error": _RAISED, "Cause": _CAUSE},
            "route": "escalated"}
    assert json.loads(caught["output"]) == want, (
        f"the caught execution output was {caught.get('output')!r}, expected {want!r}"
    )

    _, missed, events = _fail_one(ctx, sfn, worker, folded, activity_arn)
    assert missed["status"] == "FAILED", (
        f"a catcher naming {_FOLDED} must not take {_RAISED}; the execution ended "
        f"{missed['status']!r}"
    )
    got = (missed.get("error"), missed.get("cause"))
    assert got == (_RAISED, _CAUSE), f"the failed execution reported {got!r}"
    entered = [e["stateEnteredEventDetails"]["name"] for e in events
               if e["type"] == "PassStateEntered"]
    assert entered == [], f"the unmatched failure still entered {entered!r}"

    # Deleting both state machines makes them unreadable; the role is removed only after that.
    _delete_machines(sfn, [exact, folded], _allow(ctx, 20.0, 30.0))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
