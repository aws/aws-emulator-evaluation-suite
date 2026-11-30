"""parallel-branch-access-denial-caught-as-service-exception-not-states-permissions."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "parallel-branch-access-denial-caught-as-service-exception-not-states-permissions"
GROUP = "error-handling"
SERVICES = ["stepfunctions"]

_TAGS = [{"key": "sim2real", "value": "branch-denial-catch"}]
_TERMINAL = ("SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED")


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


def _wait_s(ctx, cap: float) -> float:
    """A wait bounded by the check's remaining time, never below a short floor."""
    left = ctx.time_left()
    if left is None:
        return cap
    return max(10.0, min(cap, left - 30.0))


def _delete_machine(sfn, arn: str) -> None:
    """Delete the state machine; return once it is gone, or DELETING with no running execution
    left to use its role."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + 45.0
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn).get("status")
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        running = sfn.list_executions(stateMachineArn=arn, statusFilter="RUNNING",
                                      maxResults=1)["executions"]
        if status == "DELETING" and not running:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine {status!r} with running executions 45 s after "
                                 "DeleteStateMachine")
        time.sleep(2)


def _stop_if_running(sfn, arn: str) -> None:
    if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=arn)


def _execute(ctx, sfn, machine: str, payload: dict) -> dict:
    """Start one execution and poll it to a terminal status."""
    arn = sfn.start_execution(stateMachineArn=machine, input=json.dumps(payload))["executionArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: _stop_if_running(sfn, a), "ExecutionDoesNotExist"))
    deadline = time.monotonic() + _wait_s(ctx, 90.0)
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] in _TERMINAL:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still {desc['status']!r} when its wait ran out")
        time.sleep(1)


def _definition() -> dict:
    """A Parallel whose second branch describes the activity named in the input."""
    return {
        "StartAt": "Fan",
        "States": {
            "Fan": {
                "Type": "Parallel",
                "Branches": [
                    {"StartAt": "Marker", "States": {
                        "Marker": {"Type": "Pass", "Result": "sibling-done", "End": True}}},
                    {"StartAt": "Describe", "States": {
                        "Describe": {
                            "Type": "Task",
                            "Resource": "arn:aws:states:::aws-sdk:sfn:describeActivity",
                            "Parameters": {"ActivityArn.$": "$.target"},
                            "ResultSelector": {"name.$": "$.Name"},
                            "End": True}}},
                ],
                "ResultPath": "$.branches",
                "Catch": [
                    {"ErrorEquals": ["States.Permissions"], "ResultPath": "$.caught",
                     "Next": "ViaStatesPermissions"},
                    {"ErrorEquals": ["Sfn.SfnException"], "ResultPath": "$.caught",
                     "Next": "ViaServiceException"},
                ],
                "End": True,
            },
            "ViaStatesPermissions": {"Type": "Pass", "Result": "states-permissions",
                                     "ResultPath": "$.route", "End": True},
            "ViaServiceException": {"Type": "Pass", "Result": "service-exception",
                                    "ResultPath": "$.route", "End": True},
        },
    }


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A denied call in one Parallel branch fails the branch with the service-prefixed exception,
    which the Parallel's Catch naming it records; its States.Permissions catcher never fires.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")

    allowed_name = ctx.unique_name("sim2real-act-allowed-")
    allowed = sfn.create_activity(name=allowed_name, tags=_TAGS)["activityArn"]
    ctx.on_cleanup(_teardown(lambda: sfn.delete_activity(activityArn=allowed),
                             "ActivityDoesNotExist"))
    withheld_name = ctx.unique_name("sim2real-act-withheld-")
    withheld = sfn.create_activity(name=withheld_name, tags=_TAGS)["activityArn"]
    ctx.on_cleanup(_teardown(lambda: sfn.delete_activity(activityArn=withheld),
                             "ActivityDoesNotExist"))

    role = ctx.unique_name("sim2real-sfn-exec-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": "branch-denial-catch"}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "states:DescribeActivity", "Resource": allowed}]}
    iam.put_role_policy(RoleName=role, PolicyName="describe-one-activity",
                        PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="describe-one-activity"),
        "NoSuchEntity"))

    machine_name = ctx.unique_name("sim2real-sm-branchdenial-")
    machine = None
    for attempt in range(10):
        try:
            machine = sfn.create_state_machine(
                name=machine_name, definition=json.dumps(_definition()), roleArn=role_arn,
                tags=_TAGS)["stateMachineArn"]
            break
        except ClientError as exc:
            # A just-created role is not yet assumable by the service.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    ctx.on_cleanup(_teardown(lambda: _delete_machine(sfn, machine), "StateMachineDoesNotExist"))

    # Positive control: the permitted activity is described. A fresh execution is started only
    # while the new role or its inline policy is still propagating.
    granted = None
    for attempt in range(10):
        granted = _execute(ctx, sfn, machine, {"target": allowed})
        out = json.loads(granted.get("output") or "{}")
        propagating = (
            granted["status"] == "FAILED" and "not authorized to assume" in (granted.get("cause") or "")
        ) or "caught" in out
        if not propagating:
            break
        time.sleep(min(2 ** attempt, 8))
    assert granted["status"] == "SUCCEEDED", (
        f"the permitted describe ended {granted['status']!r}: {granted.get('error')!r} "
        f"{granted.get('cause')!r}")
    out = json.loads(granted["output"])
    assert out.get("branches") == ["sibling-done", {"name": allowed_name}], (
        f"the Parallel returned {out.get('branches')!r}, expected both branch results in order")
    assert "caught" not in out and "route" not in out, (
        f"a successful Task must not route through a catcher: {out!r}")

    # The one broken thing: the same Task on an activity the role has no grant for.
    denied = _execute(ctx, sfn, machine, {"target": withheld})
    assert denied["status"] == "SUCCEEDED", (
        f"the denied branch must be caught, but the execution ended {denied['status']!r}: "
        f"{denied.get('error')!r} {denied.get('cause')!r}")
    out = json.loads(denied["output"])
    assert out.get("route") == "service-exception", (
        f"the denial took route {out.get('route')!r}; it must skip the States.Permissions catcher "
        f"and match Sfn.SfnException: {out!r}")
    caught = out.get("caught")
    assert isinstance(caught, dict) and set(caught) == {"Error", "Cause"}, (
        f"ResultPath must hold exactly Error and Cause, got {caught!r}")
    assert caught["Error"] == "Sfn.SfnException", f"caught error was {caught['Error']!r}"
    assert "states:DescribeActivity" in caught["Cause"] and withheld in caught["Cause"], (
        f"the Cause must name the denied action and the activity it targeted: {caught['Cause']!r}")
    assert "branches" not in out, f"a failed Parallel must leave no branch results: {out!r}"
    assert out.get("target") == withheld, f"the catch must keep the state input: {out!r}"

    history = sfn.get_execution_history(executionArn=denied["executionArn"], maxResults=100)
    failed = [e["taskFailedEventDetails"] for e in history["events"]
              if e["type"] == "TaskFailed"]
    assert [(f["resourceType"], f["resource"], f["error"]) for f in failed] == [
        ("aws-sdk:sfn", "describeActivity", "Sfn.SfnException")], (
        f"history must record one TaskFailed with the service exception, got {failed!r}")
    kinds = [e["type"] for e in history["events"]]
    assert "ParallelStateFailed" in kinds and "ParallelStateSucceeded" not in kinds, (
        f"the branch failure must fail the Parallel state itself: {kinds!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
