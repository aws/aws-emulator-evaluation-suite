"""dotted-worker-error-matched-only-by-its-exact-name-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dotted-worker-error-matched-only-by-its-exact-name-rejected"
GROUP = "error_handling"
SERVICES = ["stepfunctions"]

_EXACT = "Ledger.Rejected"
_FINISHED = {"SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED"}
# Each catcher names a near miss of the exact name, listed ahead of the exact one.
_CATCHERS = [
    ("Ledger", "prefix"),
    ("ledger.rejected", "lower-case"),
    ("Ledger.Rejected.Final", "longer"),
    (_EXACT, "exact"),
]


def _definition(activity_arn: str) -> str:
    states = {
        "Post": {
            "Type": "Task",
            "Resource": activity_arn,
            "TimeoutSeconds": 90,
            "Catch": [{"ErrorEquals": [name], "ResultPath": "$.fault", "Next": f"Via-{label}"}
                      for name, label in _CATCHERS],
            "Next": "Posted",
        },
        "Posted": {"Type": "Pass", "End": True},
    }
    for _, label in _CATCHERS:
        states[f"Via-{label}"] = {"Type": "Pass", "End": True, "Parameters": {
            "route": label, "fault.$": "$.fault"}}
    return json.dumps({"StartAt": "Post", "States": states})


def _gone_ok(undo, *missing: str):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""
    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise
    return go


def _cap(ctx, seconds: float) -> float:
    left = ctx.time_left()
    return seconds if left is None else max(10.0, min(seconds, left - 30.0))


def _exec_role(ctx) -> str:
    """A role Step Functions may assume; an activity Task needs no permissions."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfn-errname-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"Service": "states.amazonaws.com"}}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _remove_machine(sfn, arn: str) -> None:
    """Delete the idle machine and read until it is DELETING or gone."""
    sfn.delete_state_machine(stateMachineArn=arn)
    for _ in range(60):
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if status == "DELETING":
            return
        time.sleep(2.0)
    raise AssertionError(f"state machine still {status!r} after DeleteStateMachine")


def _new_machine(ctx, sfn, role_arn: str, definition: str) -> str:
    """CreateStateMachine, waiting out only the new role's propagation (at most 10 tries)."""
    name = ctx.unique_name("sim2real-sfn-errname-")
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=definition, roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}])["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2.0 * (attempt + 1), 10.0))
            continue
        ctx.on_cleanup(lambda a=arn: _remove_machine(sfn, a))
        return arn
    raise AssertionError("unreachable")


def _fail_once(ctx, sfn, machine: str, activity: str, error: str) -> dict:
    """Start an execution, fail its one activity task with ``error``, return the final read."""
    arn = sfn.start_execution(stateMachineArn=machine,
                              input=json.dumps({"error": error}))["executionArn"]

    def halt(a=arn) -> None:
        if sfn.describe_execution(executionArn=a)["status"] == "RUNNING":
            sfn.stop_execution(executionArn=a)

    ctx.on_cleanup(_gone_ok(halt, "ExecutionDoesNotExist"))

    stop_at = time.monotonic() + _cap(ctx, 120.0)
    while True:
        task = sfn.get_activity_task(activityArn=activity, workerName="ledger-poster")
        if task.get("taskToken"):
            break
        if time.monotonic() > stop_at:
            raise AssertionError("no activity task was handed out before the wait ran out")
    assert json.loads(task["input"]) == {"error": error}, (
        f"the worker was handed {task['input']!r}, not the input of the execution raising {error!r}"
    )
    sfn.send_task_failure(taskToken=task["taskToken"], error=error, cause=f"raised {error}")

    stop_at = time.monotonic() + _cap(ctx, 120.0)
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] in _FINISHED:
            return desc
        if time.monotonic() > stop_at:
            raise AssertionError(f"execution still {desc['status']!r} when the wait ran out")
        time.sleep(1.0)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """ErrorEquals matches a worker's dotted error name exactly and case-sensitively: a prefix, a
    longer name or other case never catches it, each catches its own exact name,
    and a name no catcher spells fails the execution with that error.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    """
    sfn = ctx.client("stepfunctions", config=Config(read_timeout=75))
    role_arn = _exec_role(ctx)

    activity_name = ctx.unique_name("sim2real-sfn-errname-")
    activity = sfn.create_activity(
        name=activity_name, tags=[{"key": "sim2real", "value": CHECK}])["activityArn"]
    ctx.on_cleanup(_gone_ok(lambda: sfn.delete_activity(activityArn=activity),
                            "ActivityDoesNotExist"))
    assert activity == f"arn:aws:states:{ctx.region}:{ctx.account}:activity:{activity_name}", (
        f"CreateActivity returned an ARN of an unexpected shape: {activity!r}"
    )

    machine = _new_machine(ctx, sfn, role_arn, _definition(activity))

    for error, label in [(_EXACT, "exact"), ("Ledger", "prefix"),
                         ("Ledger.Rejected.Final", "longer"), ("ledger.rejected", "lower-case")]:
        done = _fail_once(ctx, sfn, machine, activity, error)
        assert done["status"] == "SUCCEEDED", (
            f"{error!r} should be caught, the execution ended {done['status']!r}"
        )
        out = json.loads(done["output"])
        assert out == {"route": label, "fault": {"Error": error, "Cause": f"raised {error}"}}, (
            f"{error!r} should be caught only by the catcher spelling it ({label}); output {out!r}"
        )

    shouted = "LEDGER.REJECTED"
    done = _fail_once(ctx, sfn, machine, activity, shouted)
    assert done["status"] == "FAILED", (
        f"{shouted!r} matches no catcher and should fail the execution, it ended "
        f"{done['status']!r} with output {done.get('output')!r}"
    )
    assert (done.get("error"), done.get("cause")) == (shouted, f"raised {shouted}"), (
        f"the uncaught failure should carry the worker's error and cause, got "
        f"{(done.get('error'), done.get('cause'))!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
