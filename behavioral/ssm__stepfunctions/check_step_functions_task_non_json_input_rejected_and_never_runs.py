"""step-functions-task-non-json-input-rejected-and-never-runs."""
from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "step-functions-task-non-json-input-rejected-and-never-runs"
GROUP = "maintenance-window-tasks"
SERVICES = ["ssm", "stepfunctions"]

_ENDED = {"SUCCESS", "FAILED", "TIMED_OUT", "CANCELLED", "SKIPPED_OVERLAPPING"}

# one character short of the accepted neighbour below
_BROKEN_INPUT = '{"order": 7, "kind": "restock"'
_VALID_INPUT = '{"order": 7, "kind": "restock"}'


def _teardown(undo, *not_found: str):
    """Run ``undo()`` as a cleanup; any error other than the named not-found codes raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _service_role(iam, name: str, service: str) -> str:
    doc = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}
        ],
    }
    return iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(doc),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]


def _drop_role(iam, name: str) -> None:
    for inline in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=inline)
    iam.delete_role(RoleName=name)


def _retire_machine(sfn, arn: str) -> None:
    """Delete after every execution has ended; a DELETING machine counts as deleted."""
    limit = time.monotonic() + 40
    while sfn.list_executions(stateMachineArn=arn, statusFilter="RUNNING")["executions"]:
        if time.monotonic() > limit:
            raise AssertionError("an execution kept running through 40s of teardown")
        time.sleep(2)
    sfn.delete_state_machine(stateMachineArn=arn)
    try:
        status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
            return
        raise
    if status != "DELETING":
        raise AssertionError(f"state machine reads {status!r} after its delete")


def _one_run_schedule() -> str:
    """A single-run schedule on a whole UTC minute between 60 and 120 seconds from now."""
    at = datetime.now(timezone.utc).replace(second=0, microsecond=0) + timedelta(minutes=2)
    return f"at({at.strftime('%Y-%m-%dT%H:%M:%S')})"


def _window_tasks(ssm, window_id: str) -> list:
    pages = ssm.get_paginator("describe_maintenance_window_tasks").paginate(WindowId=window_id)
    return [t for page in pages for t in page["Tasks"]]


def _ended_run(ssm, window_id: str):
    pages = ssm.get_paginator("describe_maintenance_window_executions").paginate(
        WindowId=window_id
    )
    ended = [e for page in pages for e in page["WindowExecutions"] if e["Status"] in _ENDED]
    return ended[0] if ended else None


# timing:real-time — schedule: 60 s https://docs.aws.amazon.com/systems-manager/latest/userguide/reference-cron-and-rate-expressions.html
@tags(
    "axis:rejection",
    "cap:c1",
    "cap:c4",
    "concern:negative-classes",
    "concern:data-plane",
    "plane:control",
    "plane:data",
    "dp:api",
    "timing:real-time",
)
def run(ctx) -> None:
    """A STEP_FUNCTIONS window task whose Input is not valid JSON is refused at registration and
    never starts an execution; the same input made valid registers and runs with that JSON as its input.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_MaintenanceWindowStepFunctionsParameters.html
    """
    ssm = ctx.client("ssm")
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")

    flow_role = ctx.unique_name("sim2real-xsvc-flow-")
    flow_role_arn = _service_role(iam, flow_role, "states.amazonaws.com")
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, flow_role), "NoSuchEntity"))

    flow_name = ctx.unique_name("sim2real-xsvc-noop-")
    flow_arn = f"arn:aws:states:{ctx.region}:{ctx.account}:stateMachine:{flow_name}"
    runner_role = ctx.unique_name("sim2real-xsvc-runner-")
    runner_role_arn = _service_role(iam, runner_role, "ssm.amazonaws.com")
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, runner_role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=runner_role,
        PolicyName="run-noop",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {"Effect": "Allow", "Action": "states:StartExecution", "Resource": flow_arn},
                    {
                        "Effect": "Allow",
                        "Action": ["states:DescribeExecution", "states:StopExecution"],
                        "Resource": flow_arn.replace(":stateMachine:", ":execution:") + ":*",
                    },
                ],
            }
        ),
    )

    definition = {"StartAt": "Done", "States": {"Done": {"Type": "Succeed"}}}
    created = None
    for attempt in range(8):
        try:
            created = sfn.create_state_machine(
                name=flow_name,
                definition=json.dumps(definition),
                roleArn=flow_role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # the new role may not be assumable by Step Functions yet
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 3))
    ctx.on_cleanup(
        _teardown(lambda arn=created: _retire_machine(sfn, arn), "StateMachineDoesNotExist")
    )
    assert created == flow_arn, "the state machine ARN differs from the form the role grants"

    window_id = ssm.create_maintenance_window(
        Name=ctx.unique_name("sim2real-xsvc-win-"),
        Schedule=_one_run_schedule(),
        Duration=1,
        Cutoff=0,
        AllowUnassociatedTargets=False,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["WindowId"]
    ctx.on_cleanup(
        _teardown(lambda: ssm.delete_maintenance_window(WindowId=window_id),
                  "DoesNotExistException")
    )

    def register(payload: str) -> dict:
        return ssm.register_task_with_maintenance_window(
            WindowId=window_id,
            TaskArn=flow_arn,
            TaskType="STEP_FUNCTIONS",
            ServiceRoleArn=runner_role_arn,
            Priority=1,
            TaskInvocationParameters={"StepFunctions": {"Input": payload}},
        )

    got = _refusal(lambda: register(_BROKEN_INPUT))
    assert got == ("ValidationException", "The Input parameter for Step Functions must be valid JSON."), (
        f"registering a task with non-JSON input answered {got!r}"
    )
    assert _window_tasks(ssm, window_id) == [], "the refused task is listed on the window"

    task_id = register(_VALID_INPUT)["WindowTaskId"]
    listed = _window_tasks(ssm, window_id)
    assert [t["WindowTaskId"] for t in listed] == [task_id], (
        f"window lists {len(listed)} task(s); expected only the accepted one"
    )

    left = ctx.time_left()
    budget = min(240.0, (left - 45) if left is not None else 240.0)
    deadline = time.monotonic() + budget
    ended = _ended_run(ssm, window_id)
    while ended is None:
        if time.monotonic() > deadline:
            raise AssertionError(f"no window execution ended within {budget:.0f}s")
        time.sleep(2)
        ended = _ended_run(ssm, window_id)
    if ended["Status"] != "SUCCESS":
        why = []
        for t in ssm.describe_maintenance_window_execution_tasks(
            WindowExecutionId=ended["WindowExecutionId"]
        )["WindowExecutionTaskIdentities"]:
            why.append(t.get("StatusDetails"))
            for inv in ssm.describe_maintenance_window_execution_task_invocations(
                WindowExecutionId=ended["WindowExecutionId"], TaskId=t["TaskExecutionId"]
            )["WindowExecutionTaskInvocationIdentities"]:
                why.append((inv["Status"], inv.get("StatusDetails")))
        raise AssertionError(
            f"window execution ended {ended['Status']!r}: "
            + repr(why).replace(ctx.account, "<account>")
        )

    pages = sfn.get_paginator("list_executions").paginate(stateMachineArn=flow_arn)
    runs = [e for page in pages for e in page["executions"]]
    assert runs, "the accepted task started no execution of the state machine"
    inputs = [json.loads(sfn.describe_execution(executionArn=e["executionArn"])["input"])
              for e in runs]
    wanted = json.loads(_VALID_INPUT)
    assert all(i == wanted for i in inputs), (
        f"executions ran with inputs {inputs!r}; expected only {wanted!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
