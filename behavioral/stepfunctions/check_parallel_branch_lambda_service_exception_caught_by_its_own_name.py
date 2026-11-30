"""parallel-branch-lambda-service-exception-caught-by-its-own-name."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "parallel-branch-lambda-service-exception-caught-by-its-own-name"
GROUP = "error-handling"
SERVICES = ["stepfunctions"]

_TAGS = [{"key": "sim2real", "value": "branch-lambda-error-catch"}]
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
    """A Parallel whose second branch raises the error name and cause carried in its input."""
    return {
        "StartAt": "Fan",
        "States": {
            "Fan": {
                "Type": "Parallel",
                "Branches": [
                    {"StartAt": "Marker", "States": {
                        "Marker": {"Type": "Pass", "Result": "sibling-done", "End": True}}},
                    {"StartAt": "Raise", "States": {
                        "Raise": {"Type": "Fail", "ErrorPath": "$.raise", "CausePath": "$.why"}}},
                ],
                "ResultPath": "$.branches",
                "Catch": [
                    {"ErrorEquals": ["Lambda.SdkClientException"], "ResultPath": "$.caught",
                     "Next": "ViaSdkClient"},
                    {"ErrorEquals": ["Lambda.ServiceException"], "ResultPath": "$.caught",
                     "Next": "ViaService"},
                    {"ErrorEquals": ["States.ALL"], "ResultPath": "$.caught",
                     "Next": "ViaAnyOther"},
                ],
                "End": True,
            },
            "ViaSdkClient": {"Type": "Pass", "Result": "sdk-client", "ResultPath": "$.route",
                             "End": True},
            "ViaService": {"Type": "Pass", "Result": "service", "ResultPath": "$.route",
                           "End": True},
            "ViaAnyOther": {"Type": "Pass", "Result": "any-other", "ResultPath": "$.route",
                            "End": True},
        },
    }


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Lambda.ServiceException raised in a Parallel branch is caught by the Parallel catcher naming
    it exactly, past an earlier Lambda.SdkClientException catcher that takes only its own name.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")

    role = ctx.unique_name("sim2real-sfn-exec-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": "branch-lambda-error-catch"}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    machine_name = ctx.unique_name("sim2real-sm-lambdaerr-")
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

    cases = [
        ("Lambda.ServiceException", "service"),
        ("Lambda.SdkClientException", "sdk-client"),
        ("Lambda.ServiceExceptionExtra", "any-other"),
    ]
    for error, route in cases:
        why = f"branch raised {error}"
        desc = _execute(ctx, sfn, machine, {"raise": error, "why": why})
        assert desc["status"] == "SUCCEEDED", (
            f"{error} in a branch must be caught by the Parallel, but the execution ended "
            f"{desc['status']!r}: {desc.get('error')!r} {desc.get('cause')!r}")
        out = json.loads(desc["output"])
        assert out.get("route") == route, (
            f"{error} took route {out.get('route')!r}, expected {route!r}: {out!r}")
        assert out.get("caught") == {"Error": error, "Cause": why}, (
            f"ResultPath for {error} held {out.get('caught')!r}, expected its error and cause")
        assert "branches" not in out, f"a failed Parallel must leave no branch results: {out!r}"
        history = sfn.get_execution_history(executionArn=desc["executionArn"], maxResults=100)
        kinds = [e["type"] for e in history["events"]]
        assert "ParallelStateFailed" in kinds and "ParallelStateSucceeded" not in kinds, (
            f"the branch raising {error} must fail the Parallel state itself: {kinds!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
