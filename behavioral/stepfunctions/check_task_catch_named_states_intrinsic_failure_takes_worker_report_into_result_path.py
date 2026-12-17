"""task-catch-named-states-intrinsic-failure-takes-worker-report-into-result-path."""
from __future__ import annotations

import json
import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "task-catch-named-states-intrinsic-failure-takes-worker-report-into-result-path"
GROUP = "error-handling"
SERVICES = ["stepfunctions"]

_NAMED = "States.IntrinsicFailure"
_UNPREFIXED = "IntrinsicFailure"
_CAUSE_TEXT = "payload template could not be built for parcel"
_ARN_SHAPE = r"arn:aws[a-z-]*:states:[a-z0-9-]+:\d{12}:{kind}:[A-Za-z0-9_-]+"


def _seconds_left(ctx, keep_s: float, least_s: float) -> float:
    """How long a wait may run: the runner's remaining time less a reserve, at least ``least_s``."""
    remaining = ctx.time_left()
    remaining = 240.0 if remaining is None else remaining
    return max(least_s, remaining - keep_s)


def _gone_ok(call, *missing: str):
    """Cleanup that runs ``call``; only the resource's own not-found codes are swallowed."""

    def cleanup() -> None:
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return cleanup


def _halt(sfn, execution_arn: str) -> None:
    if sfn.describe_execution(executionArn=execution_arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=execution_arn)


def _drop_machine(ctx, sfn, machine_arn: str) -> None:
    """Delete the state machine and read until it is DELETING or gone, so the role outlives its use."""
    sfn.delete_state_machine(stateMachineArn=machine_arn)
    give_up = time.monotonic() + min(60.0, _seconds_left(ctx, 5.0, 10.0))
    while True:
        try:
            # Every execution has ended before this runs, so a DELETING machine no longer uses its role.
            if sfn.describe_state_machine(stateMachineArn=machine_arn)["status"] == "DELETING":
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > give_up:
            raise AssertionError("state machine neither DELETING nor gone after its delete was accepted")
        time.sleep(2)


def _take_work(ctx, sfn, activity_arn: str) -> dict:
    """Long-poll the activity until it hands this worker the started execution's task."""
    give_up = time.monotonic() + _seconds_left(ctx, 60.0, 20.0)
    while True:
        work = sfn.get_activity_task(activityArn=activity_arn, workerName="parcel-packer")
        if work.get("taskToken"):
            return work
        if time.monotonic() > give_up:
            raise AssertionError("no activity task was handed out for the running execution")


def _finished(ctx, sfn, execution_arn: str) -> dict:
    give_up = time.monotonic() + _seconds_left(ctx, 30.0, 15.0)
    while True:
        seen = sfn.describe_execution(executionArn=execution_arn)
        if seen["status"] != "RUNNING":
            return seen
        if time.monotonic() > give_up:
            raise AssertionError(f"execution never left RUNNING: {seen['status']!r}")
        time.sleep(1)


def _events(sfn, execution_arn: str) -> list:
    pager = sfn.get_paginator("get_execution_history")
    return [ev for page in pager.paginate(executionArn=execution_arn) for ev in page["events"]]


def _pass_states_entered(events: list) -> list:
    return [ev["stateEnteredEventDetails"]["name"] for ev in events if ev["type"] == "PassStateEntered"]


def _drive(ctx, sfn, machine_arn, activity_arn, parcel, outcome):
    """Start one execution, answer its activity task with ``outcome``, return (arn, final, events)."""
    started = sfn.start_execution(stateMachineArn=machine_arn, input=json.dumps({"parcel": parcel}))
    execution_arn = started["executionArn"]
    ctx.on_cleanup(_gone_ok(lambda a=execution_arn: _halt(sfn, a), "ExecutionDoesNotExist"))
    assert re.fullmatch(_ARN_SHAPE.replace("{kind}", "execution") + r":[A-Za-z0-9_-]+",
                        execution_arn), f"StartExecution returned an ARN of unexpected shape: {execution_arn!r}"
    work = _take_work(ctx, sfn, activity_arn)
    assert json.loads(work["input"]) == {"parcel": parcel}, (
        f"the worker received {work['input']!r}, expected the parcel {parcel!r}"
    )
    if outcome is None:
        sfn.send_task_success(taskToken=work["taskToken"], output=json.dumps({"packed": parcel}))
    else:
        sfn.send_task_failure(taskToken=work["taskToken"], error=outcome, cause=f"{_CAUSE_TEXT} {parcel}")
    final = _finished(ctx, sfn, execution_arn)
    return execution_arn, final, _events(sfn, execution_arn)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Task's catcher naming States.IntrinsicFailure takes a worker failure under that exact name
    and records its Error and Cause at its ResultPath; the unprefixed name falls to States.ALL.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    """
    sfn = ctx.client("stepfunctions", config=Config(read_timeout=75))
    iam = ctx.client("iam")

    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_name = ctx.unique_name("sim2real-ifcatch-role-")
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    activity_arn = sfn.create_activity(
        name=ctx.unique_name("sim2real-ifcatch-act-"), tags=[{"key": "sim2real", "value": CHECK}],
    )["activityArn"]
    ctx.on_cleanup(_gone_ok(lambda: sfn.delete_activity(activityArn=activity_arn), "ActivityDoesNotExist"))
    assert re.fullmatch(_ARN_SHAPE.replace("{kind}", "activity"), activity_arn), (
        f"CreateActivity returned an ARN of unexpected shape: {activity_arn!r}"
    )

    definition = {
        "StartAt": "Pack",
        "States": {
            "Pack": {
                "Type": "Task",
                "Resource": activity_arn,
                "TimeoutSeconds": 200,
                "Catch": [
                    {"ErrorEquals": [_NAMED], "ResultPath": "$.fault", "Next": "Salvage"},
                    {"ErrorEquals": ["States.ALL"], "ResultPath": "$.other", "Next": "Elsewhere"},
                ],
                "Next": "Packed",
            },
            "Packed": {"Type": "Pass", "End": True},
            "Salvage": {"Type": "Pass", "End": True},
            "Elsewhere": {"Type": "Pass", "End": True},
        },
    }
    machine_arn = None
    for attempt in range(8):
        try:
            machine_arn = sfn.create_state_machine(
                name=ctx.unique_name("sim2real-ifcatch-sm-"), definition=json.dumps(definition),
                roleArn=role_arn, tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # A new role cannot be assumed by Step Functions until IAM has propagated it.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_gone_ok(lambda: _drop_machine(ctx, sfn, machine_arn), "StateMachineDoesNotExist"))

    # Control: a worker success takes Next, and no catcher touches the output.
    parcel = ctx.unique_name("p-")
    _, final, events = _drive(ctx, sfn, machine_arn, activity_arn, parcel, None)
    assert final["status"] == "SUCCEEDED", f"the control execution ended {final['status']!r}"
    assert json.loads(final["output"]) == {"packed": parcel}, (
        f"the control output was {final.get('output')!r}, expected the worker result for {parcel!r}"
    )
    assert _pass_states_entered(events) == ["Packed"], (
        f"the control entered {_pass_states_entered(events)!r}, expected only Packed"
    )

    parcel = ctx.unique_name("p-")
    _, final, events = _drive(ctx, sfn, machine_arn, activity_arn, parcel, _NAMED)
    assert final["status"] == "SUCCEEDED", (
        f"a caught {_NAMED} must leave the execution SUCCEEDED; it ended {final['status']!r} "
        f"with error {final.get('error')!r}"
    )
    assert json.loads(final["output"]) == {
        "parcel": parcel, "fault": {"Error": _NAMED, "Cause": f"{_CAUSE_TEXT} {parcel}"},
    }, f"the named catcher must write Error and Cause at $.fault beside the input; got {final['output']!r}"
    assert _pass_states_entered(events) == ["Salvage"], (
        f"after {_NAMED} the execution entered {_pass_states_entered(events)!r}, expected only Salvage"
    )
    reported = [ev["activityFailedEventDetails"] for ev in events if ev["type"] == "ActivityFailed"]
    assert reported == [{"error": _NAMED, "cause": f"{_CAUSE_TEXT} {parcel}"}], (
        f"history must hold one ActivityFailed with the reported error and cause; got {reported!r}"
    )

    # Neighbour: the same name without its States. prefix is a different error name.
    parcel = ctx.unique_name("p-")
    _, final, events = _drive(ctx, sfn, machine_arn, activity_arn, parcel, _UNPREFIXED)
    assert final["status"] == "SUCCEEDED", f"the unprefixed failure ended {final['status']!r}"
    assert json.loads(final["output"]) == {
        "parcel": parcel, "other": {"Error": _UNPREFIXED, "Cause": f"{_CAUSE_TEXT} {parcel}"},
    }, f"{_UNPREFIXED!r} must fall to the States.ALL catcher at $.other; got {final['output']!r}"
    assert _pass_states_entered(events) == ["Elsewhere"], (
        f"after {_UNPREFIXED!r} the execution entered {_pass_states_entered(events)!r}, not Elsewhere"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
