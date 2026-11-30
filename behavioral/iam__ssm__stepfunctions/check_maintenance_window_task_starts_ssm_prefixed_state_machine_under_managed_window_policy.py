"""maintenance-window-task-starts-ssm-prefixed-state-machine-under-managed-window-policy."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "maintenance-window-task-starts-ssm-prefixed-state-machine-under-managed-window-policy"
GROUP = "maintenance-window-step-functions"
SERVICES = ["iam", "ssm", "stepfunctions"]

_RUN_S = 600.0

_PASS_MACHINE = {
    "Comment": "Returns its input unchanged.",
    "StartAt": "Echo",
    "States": {"Echo": {"Type": "Pass", "End": True}},
}


_INLINE_DOCUMENTS = {
    "AmazonSSMMaintenanceWindowRole": {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": [
                    "ssm:GetAutomationExecution",
                    "ssm:GetParameters",
                    "ssm:ListCommands",
                    "ssm:SendCommand",
                    "ssm:StartAutomationExecution"
                ],
                "Resource": [
                    "*"
                ]
            },
            {
                "Effect": "Allow",
                "Action": [
                    "lambda:InvokeFunction"
                ],
                "Resource": [
                    "arn:aws:lambda:*:*:function:SSM*",
                    "arn:aws:lambda:*:*:function:*:SSM*"
                ]
            },
            {
                "Effect": "Allow",
                "Action": [
                    "states:DescribeExecution",
                    "states:StartExecution"
                ],
                "Resource": [
                    "arn:aws:states:*:*:stateMachine:SSM*",
                    "arn:aws:states:*:*:execution:SSM*"
                ]
            },
            {
                "Effect": "Allow",
                "Action": [
                    "resource-groups:ListGroups",
                    "resource-groups:ListGroupResources"
                ],
                "Resource": [
                    "*"
                ]
            },
            {
                "Effect": "Allow",
                "Action": [
                    "tag:GetResources"
                ],
                "Resource": [
                    "*"
                ]
            }
        ]
    }
}


def _inline_document(ctx, name: str) -> str:
    """The statements of the AWS-managed policy `name`, as an inline policy document."""
    partition = "aws-cn" if ctx.region.startswith("cn-") else "aws-us-gov" if ctx.region.startswith("us-gov-") else "aws"
    return json.dumps(_INLINE_DOCUMENTS[name]).replace("arn:aws:", f"arn:{partition}:")


def _teardown(undo, *not_found: str):
    """Run ``undo()`` as a cleanup; only the named not-found codes are treated as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _service_role(ctx, iam, name: str, principal: str) -> str:
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": principal},
                        "Action": "sts:AssumeRole",
                    }
                ],
            }
        ),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]

    def remove() -> None:
        for p in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=p)
        iam.delete_role(RoleName=name)

    ctx.on_cleanup(_teardown(remove, "NoSuchEntity"))
    return arn


def _poll(read, what: str, budget_s: float):
    """``read()``'s first truthy value; reads at once, then backs off from 2 s to 15 s."""
    stop = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if value:
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{what}: not seen within {budget_s}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _create_machine(sfn, name: str, role_arn: str) -> str:
    """CreateStateMachine, waiting while a new execution role is not yet assumable."""
    pause = 2.0
    for attempt in range(10):
        try:
            return sfn.create_state_machine(
                name=name,
                definition=json.dumps(_PASS_MACHINE),
                roleArn=role_arn,
                type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidArn" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 15.0)
    raise AssertionError("CreateStateMachine never accepted the new role")


@tags("axis:happy-path", "cap:c4", "cap:c7", "concern:e2e", "plane:data", "dp:api")
def run(ctx) -> None:
    """A STEP_FUNCTIONS maintenance window task whose service role holds only the statements of the
    AWS-managed window policy, inline, starts a state machine named with the SSM prefix, passing the task's input.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/configuring-maintenance-window-permissions-console.html
    """
    iam = ctx.client("iam")
    ssm = ctx.client("ssm")
    sfn = ctx.client("stepfunctions")

    machine_role = ctx.unique_name("sim2real-xsvc-mwsfn-exec-")
    machine_role_arn = _service_role(ctx, iam, machine_role, "states.amazonaws.com")
    window_role = ctx.unique_name("sim2real-xsvc-mwsfn-window-")
    window_role_arn = _service_role(ctx, iam, window_role, "ssm.amazonaws.com")
    partition = window_role_arn.split(":")[1]
    iam.put_role_policy(RoleName=window_role, PolicyName="AmazonSSMMaintenanceWindowRole",
                        PolicyDocument=_inline_document(ctx, "AmazonSSMMaintenanceWindowRole"))

    machine = ctx.unique_name("SSM-sim2real-xsvc-")
    machine_arn = _create_machine(sfn, machine, machine_role_arn)
    ctx.on_cleanup(
        _teardown(lambda: sfn.delete_state_machine(stateMachineArn=machine_arn), "StateMachineDoesNotExist")
    )

    # A one-time schedule a couple of minutes out, so the window runs exactly once.
    start = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=2)
    window_id = ssm.create_maintenance_window(
        Name=ctx.unique_name("sim2real-xsvc-mwsfn-"),
        Schedule=f"at({start.strftime('%Y-%m-%dT%H:%M:00')})",
        Duration=1,
        Cutoff=0,
        AllowUnassociatedTargets=True,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["WindowId"]
    ctx.on_cleanup(
        _teardown(lambda: ssm.delete_maintenance_window(WindowId=window_id), "DoesNotExistException")
    )

    payload = {"probe": ctx.unique_name("mwsfn-")}
    task_id = ssm.register_task_with_maintenance_window(
        WindowId=window_id,
        TaskArn=machine_arn,
        TaskType="STEP_FUNCTIONS",
        ServiceRoleArn=window_role_arn,
        Priority=1,
        TaskInvocationParameters={"StepFunctions": {"Input": json.dumps(payload)}},
    )["WindowTaskId"]

    def window_done():
        runs = ssm.describe_maintenance_window_executions(WindowId=window_id)["WindowExecutions"]
        finished = [r for r in runs if r["Status"] not in ("PENDING", "IN_PROGRESS")]
        return finished[0] if finished else None

    execution = _poll(window_done, "the window execution reaching a terminal status", _RUN_S)
    assert execution["Status"] == "SUCCESS", (
        f"the window execution ended {execution['Status']!r}: {execution.get('StatusDetails')!r}"
    )

    tasks = ssm.describe_maintenance_window_execution_tasks(
        WindowExecutionId=execution["WindowExecutionId"]
    )["WindowExecutionTaskIdentities"]
    assert [(t["TaskArn"], t["TaskType"], t["Status"]) for t in tasks] == [
        (machine_arn, "STEP_FUNCTIONS", "SUCCESS")
    ], f"the window ran tasks {[(t['TaskType'], t['Status']) for t in tasks]!r}"

    def started():
        return sfn.list_executions(stateMachineArn=machine_arn)["executions"]

    runs = _poll(started, "an execution of the state machine", 60.0)
    assert len(runs) == 1, f"the state machine was started {len(runs)} time(s), expected once"

    def succeeded():
        d = sfn.describe_execution(executionArn=runs[0]["executionArn"])
        return d if d["status"] != "RUNNING" else None

    described = _poll(succeeded, "the state machine execution finishing", 60.0)
    assert described["status"] == "SUCCEEDED", f"the execution ended {described['status']!r}"
    assert json.loads(described["input"]) == payload, (
        f"the execution received input {described['input']!r}, not the task's {payload!r}"
    )
    assert json.loads(described["output"]) == payload, (
        f"the Pass state returned {described['output']!r}, not its input"
    )

    registered = ssm.get_maintenance_window_task(WindowId=window_id, WindowTaskId=task_id)
    assert registered["ServiceRoleArn"] == window_role_arn, (
        "the task reads back a different service role than the one registered"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
