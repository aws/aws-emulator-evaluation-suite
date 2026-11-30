"""register-step-functions-task-without-pass-role-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "register-step-functions-task-without-pass-role-rejected"
GROUP = "maintenance-window-step-functions"
SERVICES = ["iam", "ssm", "stepfunctions"]

_IAM_WAIT_S = 120.0


def _teardown(undo, *not_found: str):
    """Cleanup wrapper: the given not-found codes mean gone, every other error raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _make_role(ctx, iam, name: str, trust_principal: dict) -> str:
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {"Effect": "Allow", "Principal": trust_principal, "Action": "sts:AssumeRole"}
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


def _assumed(sts, role_arn: str, session: str) -> dict:
    """Credentials of ``role_arn``, retried while its trust policy propagates."""
    pause = 1.0
    for _ in range(10):
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName=session)["Credentials"]
            return {
                "aws_access_key_id": c["AccessKeyId"],
                "aws_secret_access_key": c["SecretAccessKey"],
                "aws_session_token": c["SessionToken"],
            }
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied":
                raise
            time.sleep(pause)
            pause = min(pause * 2, 16.0)
    raise AssertionError("the caller role never became assumable")


def _once_permitted(fn, what: str):
    """``fn()`` after IAM propagation; only AccessDeniedException is waited through."""
    stop = time.monotonic() + _IAM_WAIT_S
    pause = 1.0
    for _ in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or time.monotonic() > stop:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 16.0)
    raise AssertionError(f"{what}: AccessDeniedException persisted past {_IAM_WAIT_S}s")


def _refused_with(fn) -> tuple[str, str]:
    """(code, message) of ``fn``'s refusal; raises when ``fn`` is accepted."""
    try:
        accepted = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the registration was expected to be refused, it returned {accepted!r}")


def _task_roles(ssm, window_id: str) -> list[str]:
    out: list[str] = []
    for page in ssm.get_paginator("describe_maintenance_window_tasks").paginate(WindowId=window_id):
        out.extend(t.get("ServiceRoleArn", "") for t in page["Tasks"])
    return out


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Registering a STEP_FUNCTIONS window task needs iam:PassRole on its service role: a caller
    allowed to pass only one of two roles is refused for the other and registers nothing.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/configuring-maintenance-window-permissions-console.html
    """
    iam = ctx.client("iam")
    ssm = ctx.client("ssm")
    sts = ctx.client("sts")
    sfn = ctx.client("stepfunctions")

    exec_role_arn = _make_role(
        ctx, iam, ctx.unique_name("sim2real-xsvc-pr-exec-"), {"Service": "states.amazonaws.com"}
    )
    passable = ctx.unique_name("sim2real-xsvc-pr-ok-")
    passable_arn = _make_role(ctx, iam, passable, {"Service": "ssm.amazonaws.com"})
    withheld = ctx.unique_name("sim2real-xsvc-pr-no-")
    withheld_arn = _make_role(ctx, iam, withheld, {"Service": "ssm.amazonaws.com"})

    pause = 2.0
    for attempt in range(10):
        try:
            machine_arn = sfn.create_state_machine(
                name=ctx.unique_name("SSM-sim2real-xsvc-pr-"),
                definition=json.dumps(
                    {"StartAt": "Done", "States": {"Done": {"Type": "Succeed"}}}
                ),
                roleArn=exec_role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidArn" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 15.0)
    ctx.on_cleanup(
        _teardown(lambda: sfn.delete_state_machine(stateMachineArn=machine_arn), "StateMachineDoesNotExist")
    )

    window_id = ssm.create_maintenance_window(
        Name=ctx.unique_name("sim2real-xsvc-pr-"),
        Schedule="cron(0 4 ? * SUN *)",
        Duration=1,
        Cutoff=0,
        AllowUnassociatedTargets=True,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["WindowId"]
    ctx.on_cleanup(
        _teardown(lambda: ssm.delete_maintenance_window(WindowId=window_id), "DoesNotExistException")
    )
    # Disabled, so the window never runs what this check registers.
    ssm.update_maintenance_window(WindowId=window_id, Enabled=False)

    caller_role = ctx.unique_name("sim2real-xsvc-pr-caller-")
    caller_arn = _make_role(ctx, iam, caller_role, {"AWS": f"arn:aws:iam::{ctx.account}:root"})
    iam.put_role_policy(
        RoleName=caller_role,
        PolicyName="register-tasks",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": "ssm:RegisterTaskWithMaintenanceWindow",
                        "Resource": "*",
                    },
                    {"Effect": "Allow", "Action": "iam:PassRole", "Resource": passable_arn},
                ],
            }
        ),
    )
    session = ctx.unique_name("pr-")
    caller = ctx.client("ssm", creds=_assumed(sts, caller_arn, session))

    def register(role_arn: str):
        return caller.register_task_with_maintenance_window(
            WindowId=window_id,
            TaskArn=machine_arn,
            TaskType="STEP_FUNCTIONS",
            ServiceRoleArn=role_arn,
            Priority=1,
            TaskInvocationParameters={"StepFunctions": {"Input": "{}"}},
        )

    accepted = _once_permitted(lambda: register(passable_arn), "registering with the passable role")
    assert accepted["WindowTaskId"], f"the accepted registration returned {accepted!r}"

    code, message = _refused_with(lambda: register(withheld_arn))
    assert code == "AccessDeniedException", (
        f"withheld role registration: expected AccessDeniedException, got {code!r}"
    )
    # The caller's session ARN and the withheld role's ARN are the request's own values in between.
    assert message.startswith("User: arn:") and message.endswith(
        " because no identity-based policy allows the iam:PassRole action"
    ), f"PassRole refusal ran {message!r}"
    assert " is not authorized to perform: iam:PassRole on resource: arn:" in message, (
        f"PassRole refusal should name iam:PassRole on a role ARN, got {message!r}"
    )

    roles = _task_roles(ssm, window_id)
    assert roles == [passable_arn], (
        f"the window should hold only the task with the passable role; it holds {len(roles)} "
        f"task(s), passable present: {passable_arn in roles}, withheld present: {withheld_arn in roles}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
