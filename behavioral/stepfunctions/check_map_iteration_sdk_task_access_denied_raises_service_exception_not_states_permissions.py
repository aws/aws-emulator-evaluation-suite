"""map-iteration-sdk-task-access-denied-raises-service-exception-not-states-permissions."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "map-iteration-sdk-task-access-denied-raises-service-exception-not-states-permissions"
GROUP = "error_handling"
SERVICES = ["stepfunctions"]

_SDK_ERROR = "Sfn.SfnException"
_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _left(ctx, floor_s: float = 30.0) -> float:
    left = ctx.time_left()
    return max(floor_s, (left if left is not None else 240.0) - 30.0)


def _lookup_flow() -> str:
    """Each Map item names an activity that an SDK-integration Task describes; the Map lists a
    States.Permissions catcher ahead of a States.ALL one, each recording the caught error."""
    return json.dumps({
        "StartAt": "Lookup",
        "States": {
            "Lookup": {
                "Type": "Map",
                "ItemsPath": "$.targets",
                "MaxConcurrency": 1,
                "ItemProcessor": {
                    "ProcessorConfig": {"Mode": "INLINE"},
                    "StartAt": "Describe",
                    "States": {
                        "Describe": {
                            "Type": "Task",
                            "Resource": "arn:aws:states:::aws-sdk:sfn:describeActivity",
                            "Parameters": {"ActivityArn.$": "$.arn"},
                            "ResultSelector": {"name.$": "$.Name"},
                            "End": True,
                        }
                    },
                },
                "ResultPath": "$.found",
                "Catch": [
                    {"ErrorEquals": ["States.Permissions"], "ResultPath": "$.fault",
                     "Next": "ByPermissions"},
                    {"ErrorEquals": ["States.ALL"], "ResultPath": "$.fault", "Next": "ByAll"},
                ],
                "Next": "Found",
            },
            "Found": {"Type": "Pass", "Parameters": {"route": "found", "found.$": "$.found"},
                      "End": True},
            "ByPermissions": {"Type": "Pass", "End": True,
                              "Parameters": {"route": "permissions", "error.$": "$.fault.Error"}},
            "ByAll": {"Type": "Pass", "End": True,
                      "Parameters": {"route": "all", "error.$": "$.fault.Error"}},
        },
    })


def _remove_machine(sfn, arn: str, budget_s: float) -> None:
    """Delete the machine; wait until it is gone, or deleting with nothing left running."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn).get("status")
            busy = sfn.list_executions(stateMachineArn=arn, statusFilter="RUNNING")["executions"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if status == "DELETING" and not busy:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine not deleting after {budget_s:.0f}s: {status!r}")
        time.sleep(2.0)


def _execute(ctx, sfn, sm_arn: str, targets: list) -> dict:
    arn = sfn.start_execution(stateMachineArn=sm_arn,
                              input=json.dumps({"targets": targets}))["executionArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: sfn.stop_execution(executionArn=a)
                             if sfn.describe_execution(executionArn=a)["status"] == "RUNNING"
                             else None, "ExecutionDoesNotExist"))
    deadline = time.monotonic() + _left(ctx)
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution over {targets!r} still RUNNING")
        time.sleep(1.0)


@tags("axis:rejection", "cap:c3", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """An SDK-integration Task its role may not call fails its Map iteration with Sfn.SfnException,
    not States.Permissions: a States.Permissions catcher is passed over and States.ALL catches it.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/supported-services-awssdk.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")

    granted_arn = sfn.create_activity(
        name=ctx.unique_name("sim2real-sfn-perm-a-"), tags=[{"key": "sim2real", "value": CHECK}],
    )["activityArn"]
    ctx.on_cleanup(_teardown(lambda: sfn.delete_activity(activityArn=granted_arn),
                             "ActivityDoesNotExist"))
    withheld_arn = sfn.create_activity(
        name=ctx.unique_name("sim2real-sfn-perm-w-"), tags=[{"key": "sim2real", "value": CHECK}],
    )["activityArn"]
    ctx.on_cleanup(_teardown(lambda: sfn.delete_activity(activityArn=withheld_arn),
                             "ActivityDoesNotExist"))

    role_name = ctx.unique_name("sim2real-sfn-perm-")
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    # The role may describe the first activity only; the second is outside its policy.
    iam.put_role_policy(
        RoleName=role_name, PolicyName="describe-one-activity",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "states:DescribeActivity", "Resource": granted_arn}]}),
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(
        RoleName=role_name, PolicyName="describe-one-activity"), "NoSuchEntity"))

    sm_name = ctx.unique_name("sim2real-sfn-perm-")
    sm_arn = None
    for attempt in range(10):
        try:
            sm_arn = sfn.create_state_machine(
                name=sm_name, definition=_lookup_flow(), roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2.0 * (attempt + 1), 8.0))  # poll-interval: IAM trust propagation backoff
    ctx.on_cleanup(lambda a=sm_arn: _remove_machine(sfn, a, max(20.0, (ctx.time_left() or 60.0) - 5.0)))

    granted_name = granted_arn.rsplit(":", 1)[-1]
    # Positive control: the granted activity is described. IAM exposes no signal that the new
    # role and its policy are in effect, so only a caught refusal of that role is retried, a
    # bounded number of times: the role not yet assumable (States.TaskFailed) or its policy not yet
    # applied (the service-prefixed error). Any other outcome is asserted at once.
    ok = None
    for attempt in range(8):
        ok = _execute(ctx, sfn, sm_arn, [{"arn": granted_arn}])
        out = json.loads(ok.get("output") or "{}")
        refused = (ok["status"] == "SUCCEEDED" and out.get("route") == "all"
                   and out.get("error") in ("States.TaskFailed", _SDK_ERROR))
        if not refused:
            break
        time.sleep(min(3.0 * (attempt + 1), 12.0))  # poll-interval: IAM propagation backoff
    assert ok["status"] == "SUCCEEDED", f"granted lookup ended {ok['status']!r}: {ok.get('error')!r}"
    ok_out = json.loads(ok["output"])
    assert ok_out == {"route": "found", "found": [{"name": granted_name}]}, (
        f"granted lookup produced {ok_out!r}")

    # The subject: the second item names the activity the role may not describe.
    denied = _execute(ctx, sfn, sm_arn, [{"arn": granted_arn}, {"arn": withheld_arn}])
    assert denied["status"] == "SUCCEEDED", (
        f"the States.ALL catcher must recover the denied iteration; got {denied['status']!r}: "
        f"{denied.get('error')!r}")
    denied_out = json.loads(denied["output"])
    assert denied_out == {"route": "all", "error": _SDK_ERROR}, (
        f"the denied SDK call must be caught by States.ALL as {_SDK_ERROR!r}, passing over the "
        f"States.Permissions catcher; got {denied_out!r}")

    # The refusal is per resource: in the same run the granted item's call still succeeds, and
    # only the withheld item's call fails, once and unretried, with the service-prefixed error.
    events = []
    for page in sfn.get_paginator("get_execution_history").paginate(
            executionArn=denied["executionArn"]):
        events.extend(page["events"])
    succeeded = [e for e in events if e["type"] == "TaskSucceeded"]
    failed = [e["taskFailedEventDetails"].get("error") for e in events if e["type"] == "TaskFailed"]
    assert len(succeeded) == 1, (
        f"the granted item's call must succeed once in the denied run; got {len(succeeded)}")
    assert failed == [_SDK_ERROR], (
        f"only the withheld item's call must fail, as {_SDK_ERROR!r}; got {failed!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
