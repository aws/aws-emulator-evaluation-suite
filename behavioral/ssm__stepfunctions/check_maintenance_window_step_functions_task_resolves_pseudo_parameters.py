"""maintenance-window-step-functions-task-resolves-pseudo-parameters."""
from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "maintenance-window-step-functions-task-resolves-pseudo-parameters"
GROUP = "maintenance-window-tasks"
SERVICES = ["ssm", "stepfunctions"]

_FINISHED = {"SUCCESS", "FAILED", "TIMED_OUT", "CANCELLED", "SKIPPED_OVERLAPPING"}

_PASS_MACHINE = {
    "Comment": "echoes its input",
    "StartAt": "Echo",
    "States": {"Echo": {"Type": "Pass", "End": True}},
}

_TEMPLATE = {
    "window": "{{WINDOW_ID}}",
    "windowTask": "{{WINDOW_TASK_ID}}",
    "windowExecution": "{{WINDOW_EXECUTION_ID}}",
    "taskExecution": "{{TASK_EXECUTION_ID}}",
    "invocation": "{{INVOCATION_ID}}",
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(ctx, read, what: str, *, cap_s: float = 240.0):
    """Poll ``read()`` until it returns something truthy, within the time the check has left."""
    left = ctx.time_left()
    budget = min(cap_s, (left - 45) if left is not None else cap_s)
    deadline = time.monotonic() + budget
    while True:
        got = read()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget:.0f}s")
        time.sleep(2)


def _role(iam, name: str, principal: str) -> str:
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}
        ],
    }
    return iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]


def _delete_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _delete_machine(sfn, arn: str) -> None:
    """Delete once no execution still runs; DELETING or gone both mean the delete took."""
    deadline = time.monotonic() + 40
    while sfn.list_executions(stateMachineArn=arn, statusFilter="RUNNING")["executions"]:
        if time.monotonic() > deadline:
            raise AssertionError("an execution was still running 40s into teardown")
        time.sleep(2)
    sfn.delete_state_machine(stateMachineArn=arn)
    try:
        status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
            return
        raise
    if status != "DELETING":
        raise AssertionError(f"state machine status {status!r} after its delete")


def _single_run_at() -> str:
    """``at(...)`` on the whole UTC minute that is 60 to 120 seconds away: the window runs once."""
    when = datetime.now(timezone.utc).replace(second=0, microsecond=0) + timedelta(minutes=2)
    return "at(" + when.strftime("%Y-%m-%dT%H:%M:%S") + ")"


def _first_finished_execution(ssm, window_id: str):
    pages = ssm.get_paginator("describe_maintenance_window_executions").paginate(
        WindowId=window_id
    )
    runs = [e for page in pages for e in page["WindowExecutions"]]
    done = [e for e in runs if e["Status"] in _FINISHED]
    return done[0] if done else None


# timing:real-time — schedule: 60 s https://docs.aws.amazon.com/systems-manager/latest/userguide/reference-cron-and-rate-expressions.html
@tags(
    "axis:happy-path",
    "cap:c3",
    "cap:c4",
    "concern:data-plane",
    "plane:data",
    "dp:api",
    "timing:real-time",
)
def run(ctx) -> None:
    """A scheduled STEP_FUNCTIONS window task starts an execution of its state machine whose input
    has every window, task, execution and invocation pseudo parameter replaced by the live ids.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/maintenance-window-tasks-pseudo-parameters.html
    """
    ssm = ctx.client("ssm")
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")

    machine_role = ctx.unique_name("sim2real-xsvc-sfnrole-")
    machine_role_arn = _role(iam, machine_role, "states.amazonaws.com")
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, machine_role), "NoSuchEntity"))

    machine_name = ctx.unique_name("sim2real-xsvc-echo-")
    task_role = ctx.unique_name("sim2real-xsvc-mwrole-")
    task_role_arn = _role(iam, task_role, "ssm.amazonaws.com")
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, task_role), "NoSuchEntity"))
    executions = f"arn:aws:states:{ctx.region}:{ctx.account}:execution:{machine_name}:*"
    machine_arn_form = f"arn:aws:states:{ctx.region}:{ctx.account}:stateMachine:{machine_name}"
    iam.put_role_policy(
        RoleName=task_role,
        PolicyName="start-echo",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {"Effect": "Allow", "Action": "states:StartExecution",
                     "Resource": machine_arn_form},
                    {"Effect": "Allow",
                     "Action": ["states:DescribeExecution", "states:StopExecution"],
                     "Resource": executions},
                ],
            }
        ),
    )

    machine_arn = None
    for attempt in range(8):
        try:
            machine_arn = sfn.create_state_machine(
                name=machine_name,
                definition=json.dumps(_PASS_MACHINE),
                roleArn=machine_role_arn,
                type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # a just-created role is not yet assumable by Step Functions
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 3))
    ctx.on_cleanup(
        _teardown(lambda arn=machine_arn: _delete_machine(sfn, arn), "StateMachineDoesNotExist")
    )
    assert machine_arn == machine_arn_form, (
        f"state machine ARN {machine_arn!r} is not of the form the task policy grants"
    )

    window_id = ssm.create_maintenance_window(
        Name=ctx.unique_name("sim2real-xsvc-mw-"),
        Schedule=_single_run_at(),
        Duration=1,
        Cutoff=0,
        AllowUnassociatedTargets=False,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["WindowId"]
    ctx.on_cleanup(
        _teardown(lambda: ssm.delete_maintenance_window(WindowId=window_id),
                  "DoesNotExistException")
    )

    task_id = ssm.register_task_with_maintenance_window(
        WindowId=window_id,
        TaskArn=machine_arn,
        TaskType="STEP_FUNCTIONS",
        ServiceRoleArn=task_role_arn,
        Priority=1,
        TaskInvocationParameters={"StepFunctions": {"Input": json.dumps(_TEMPLATE)}},
    )["WindowTaskId"]

    run_ = _wait_for(
        ctx, lambda: _first_finished_execution(ssm, window_id), "a finished window execution"
    )
    assert run_["Status"] == "SUCCESS", (
        f"window execution finished {run_['Status']!r}: {run_.get('StatusDetails')!r}"
    )
    run_id = run_["WindowExecutionId"]

    tasks = ssm.describe_maintenance_window_execution_tasks(WindowExecutionId=run_id)[
        "WindowExecutionTaskIdentities"
    ]
    assert [t["TaskArn"] for t in tasks] == [machine_arn], (
        f"window execution ran tasks {[t['TaskArn'] for t in tasks]!r}, expected the one machine"
    )
    task_execution_id = tasks[0]["TaskExecutionId"]
    assert tasks[0]["TaskType"] == "STEP_FUNCTIONS", f"task type {tasks[0]['TaskType']!r}"

    invocations = ssm.describe_maintenance_window_execution_task_invocations(
        WindowExecutionId=run_id, TaskId=task_execution_id
    )["WindowExecutionTaskInvocationIdentities"]
    assert len(invocations) == 1, f"expected one invocation, got {len(invocations)}"
    invocation = invocations[0]
    assert invocation["Status"] == "SUCCESS", (
        f"invocation finished {invocation['Status']!r}: {invocation.get('StatusDetails')!r}"
    )

    execution = sfn.describe_execution(executionArn=invocation["ExecutionId"])
    assert execution["stateMachineArn"] == machine_arn, (
        "the invocation's execution belongs to a different state machine"
    )
    assert execution["status"] == "SUCCEEDED", f"execution status {execution['status']!r}"
    got = json.loads(execution["input"])
    expected = {
        "window": window_id,
        "windowTask": task_id,
        "windowExecution": run_id,
        "taskExecution": task_execution_id,
        "invocation": invocation["InvocationId"],
    }
    mismatched = sorted(k for k in expected if got.get(k) != expected[k])
    assert not mismatched, (
        f"pseudo parameters {mismatched!r} were not resolved to the live ids; input keys were "
        f"{sorted(got)!r}, still-literal placeholders "
        f"{sorted(k for k in mismatched if '{{' in str(got.get(k)))!r}"
    )
    assert json.loads(execution["output"]) == got, "the Pass state did not echo its input"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
