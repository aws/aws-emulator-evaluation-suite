"""task-timeout-failure-details-carry-error-without-cause."""
from __future__ import annotations

import json
import re
import time
from concurrent.futures import ThreadPoolExecutor

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "task-timeout-failure-details-carry-error-without-cause"
GROUP = "error_handling"
SERVICES = ["stepfunctions"]

# A deleted state machine reads DELETING for a while; cleanup waits at most this long so the
# role delete after it still fits the cleanup chain's budget.
_CLEANUP_WAIT_S = 40.0
_TIMEOUT = "States.Timeout"
_ENDED = {"SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED"}
_UNPROPAGATED = {"States.TaskFailed", "StepFunctions.AWSStepFunctionsException"}


def _quiet(fn, *missing: str):
    """Teardown that tolerates only the resource's own not-found codes."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return call


def _retire(sfn, arns: list, budget_s: float) -> None:
    """Delete each machine, then poll until all read absent, so their role outlives them."""
    for arn in arns:
        try:
            sfn.delete_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
                raise
    deadline = time.monotonic() + budget_s
    pending = list(arns)
    while True:
        still = []
        for arn in pending:
            try:
                sfn.describe_state_machine(stateMachineArn=arn)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
                    raise
                continue
            still.append(arn)
        pending = still
        if not pending:
            return
        if time.monotonic() > deadline:
            names = [a.rsplit(":", 1)[1] for a in pending]
            raise AssertionError(f"deleted state machines still read present: {names!r}")
        time.sleep(2)


def _once_retired(sfn, machines: list, undo):
    """Run ``undo`` only after every machine reads absent; raise and keep it otherwise."""

    def run_after() -> None:
        _retire(sfn, machines, 0.0)
        undo()

    return run_after


def _workflow(ctx, sfn, role_arn: str, states: dict, made: list) -> str:
    name = ctx.unique_name("sim2real-sfn-tmo-")
    doc = json.dumps({"StartAt": next(iter(states)), "States": states})
    arn = ""
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=doc, roleArn=role_arn, type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # Until IAM propagates the fresh role, Step Functions cannot assume it.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(2)
    made.append(arn)
    ctx.on_cleanup(_quiet(lambda a=arn: sfn.delete_state_machine(stateMachineArn=a),
                          "StateMachineDoesNotExist"))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:states:{ctx.region}:{ctx.account}:stateMachine:{re.escape(name)}", arn
    ), f"state machine ARN shape unexpected: {arn!r}"
    return arn


def _begin(ctx, sfn, machine_arn: str) -> str:
    exec_arn = sfn.start_execution(stateMachineArn=machine_arn, input="{}")["executionArn"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:states:{ctx.region}:{ctx.account}:execution:[^:]+:[0-9a-f-]{{36}}",
        exec_arn,
    ), f"execution ARN shape unexpected: {exec_arn!r}"
    return exec_arn


def _settle(ctx, sfn, exec_arn: str) -> dict:
    left = ctx.time_left()
    end = time.monotonic() + max(30.0, (240.0 if left is None else left) - 60.0)
    while True:
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] in _ENDED:
            return desc
        if time.monotonic() > end:
            raise AssertionError(f"execution still {desc['status']!r} at its deadline")
        time.sleep(1)


def _events(sfn, exec_arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=exec_arn)
    return [e for page in pages for e in page["events"]]


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """An uncaught task timeout fails the run with error States.Timeout and no cause, for an
    activity a worker claimed and for a callback task whose token is never returned.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/state-task.html
    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/connect-to-resource.html
    """
    sfn = ctx.client("stepfunctions")
    worker = ctx.client("stepfunctions", config=Config(read_timeout=75))
    iam = ctx.client("iam")

    role = ctx.unique_name("sim2real-sfn-tmo-")
    made: list = []
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_quiet(_once_retired(sfn, made, lambda: iam.delete_role(RoleName=role)),
                          "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        f"role ARN shape unexpected: {role_arn!r}"
    )

    # The callback leg starts a child machine of this check; the role may start only that one.
    child_arn = _workflow(ctx, sfn, role_arn, {"Hold": {"Type": "Pass", "End": True}}, made)
    iam.put_role_policy(
        RoleName=role, PolicyName="start-child",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "states:StartExecution",
                           "Resource": child_arn}],
        }),
    )
    ctx.on_cleanup(_quiet(_once_retired(
        sfn, made, lambda: iam.delete_role_policy(RoleName=role, PolicyName="start-child")
    ), "NoSuchEntity"))
    # Runs before the policy and role deletes: it deletes every machine and waits for each.
    ctx.on_cleanup(lambda: _retire(sfn, made, _CLEANUP_WAIT_S))

    activity_arn = sfn.create_activity(
        name=ctx.unique_name("sim2real-sfn-tmo-act-"), tags=[{"key": "sim2real", "value": CHECK}]
    )["activityArn"]
    ctx.on_cleanup(_quiet(lambda: sfn.delete_activity(activityArn=activity_arn),
                          "ActivityDoesNotExist"))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:states:{ctx.region}:{ctx.account}:activity:sim2real-sfn-tmo-act-.+",
        activity_arn,
    ), f"activity ARN shape unexpected: {activity_arn!r}"

    act_machine = _workflow(ctx, sfn, role_arn, {
        "Work": {"Type": "Task", "Resource": activity_arn, "TimeoutSeconds": 1, "End": True},
    }, made)
    # The worker is already polling when the task is scheduled, so it claims it at once.
    with ThreadPoolExecutor(max_workers=1) as pool:
        claim = pool.submit(worker.get_activity_task, activityArn=activity_arn, workerName="idle")
        act_exec = _begin(ctx, sfn, act_machine)
        claimed = claim.result()
    assert claimed.get("taskToken"), f"the polling worker was handed no task: {claimed!r}"
    act = _settle(ctx, sfn, act_exec)
    act_seen = {"status": act["status"], "error": act.get("error"), "has_cause": "cause" in act}
    want = {"status": "FAILED", "error": _TIMEOUT, "has_cause": False}
    assert act_seen == want, f"the activity run ended {act_seen!r}, expected {want!r}"
    act_events = _events(sfn, act_exec)
    act_types = [e["type"] for e in act_events]
    want_act = ["ExecutionStarted", "TaskStateEntered", "ActivityScheduled", "ActivityStarted",
                "ActivityTimedOut", "ExecutionFailed"]
    assert act_types == want_act, f"activity history was {act_types!r}, expected {want_act!r}"
    assert act_events[-1]["executionFailedEventDetails"] == {"error": _TIMEOUT}, (
        f"ExecutionFailed details were {act_events[-1]['executionFailedEventDetails']!r}"
    )
    assert act_events[-2]["activityTimedOutEventDetails"] == {"error": _TIMEOUT}, (
        f"ActivityTimedOut details were {act_events[-2]['activityTimedOutEventDetails']!r}"
    )

    cb_machine = _workflow(ctx, sfn, role_arn, {
        "Delegate": {
            "Type": "Task",
            "Resource": "arn:aws:states:::states:startExecution.waitForTaskToken",
            "Parameters": {"StateMachineArn": child_arn, "Input": {"token.$": "$$.Task.Token"}},
            "TimeoutSeconds": 1,
            "End": True,
        },
    }, made)
    cb = {}
    cb_events: list = []
    for attempt in range(6):
        cb = _settle(ctx, sfn, _begin(ctx, sfn, cb_machine))
        cb_events = _events(sfn, cb["executionArn"])
        # The inline policy is refused until IAM propagates it, surfacing as either code below;
        # no API reports that moment.
        if cb.get("error") not in _UNPROPAGATED or attempt == 5:
            break
        time.sleep(2 ** attempt)
    cb_seen = {"status": cb["status"], "error": cb.get("error"), "has_cause": "cause" in cb}
    assert cb_seen == want, (
        f"the callback run ended {cb_seen!r}, expected {want!r}; cause: "
        f"{re.sub(r'[0-9]{12}', '<account>', cb.get('cause', ''))!r}"
    )
    cb_types = [e["type"] for e in cb_events]
    want_cb = ["ExecutionStarted", "TaskStateEntered", "TaskScheduled", "TaskStarted",
               "TaskSubmitted", "TaskTimedOut", "ExecutionFailed"]
    assert cb_types == want_cb, f"callback history was {cb_types!r}, expected {want_cb!r}"
    assert cb_events[-1]["executionFailedEventDetails"] == {"error": _TIMEOUT}, (
        f"ExecutionFailed details were {cb_events[-1]['executionFailedEventDetails']!r}"
    )
    timed_out = cb_events[-2]["taskTimedOutEventDetails"]
    assert timed_out == {"resourceType": "states", "resource": "startExecution.waitForTaskToken",
                         "error": _TIMEOUT}, f"TaskTimedOut details were {timed_out!r}"

    # The child really received the token: its run carries it as input.
    child_runs = [
        r for page in sfn.get_paginator("list_executions").paginate(stateMachineArn=child_arn)
        for r in page["executions"]
    ]
    assert child_runs, "the callback task started no child execution"
    child = _settle(ctx, sfn, child_runs[0]["executionArn"])
    assert child["status"] == "SUCCEEDED", f"the child run ended {child['status']!r}"
    child_input = json.loads(child["input"])
    assert set(child_input) == {"token"}, (
        f"the child input keys were {sorted(child_input)!r}, expected ['token']"
    )
    token = child_input["token"]
    assert isinstance(token, str) and token, f"the child got no task token: {token!r}"

    left = ctx.time_left()
    _retire(sfn, made, max(60.0, (240.0 if left is None else left) - 30.0))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
