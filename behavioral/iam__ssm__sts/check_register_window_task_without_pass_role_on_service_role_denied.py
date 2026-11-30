"""register-window-task-without-pass-role-on-service-role-denied."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "register-window-task-without-pass-role-on-service-role-denied"
GROUP = "iam-authorization"
SERVICES = ["iam", "ssm", "sts"]


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises instead.

    A new role session's token can briefly be unrecognized by SSM; that answer is retried.
    """
    for attempt in range(10):
        try:
            out = fn()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "UnrecognizedClientException" and attempt < 9:
                time.sleep(min(2 ** attempt, 8))
                continue
            return code, exc.response["Error"]["Message"]
        raise AssertionError(f"the call was expected to be refused but returned {out!r}")
    raise AssertionError("unreachable")


def _teardown(undo, *gone: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_undo


def _backoff(fn, code: str):
    """``fn()``, retrying ``code`` with backoff while a role or policy propagates."""
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            settling = {code, "UnrecognizedClientException"}
            if exc.response["Error"]["Code"] not in settling or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    raise AssertionError("unreachable")


def _role(ctx, iam, label: str, trust_principal: dict, statements: list) -> tuple[str, str]:
    name = ctx.unique_name(f"sim2real-xsvc-{label}-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": trust_principal, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="grant", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": statements}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="grant"), "NoSuchEntity"))
    return name, arn


def _session_ssm(ctx, sts, role_arn: str, session: str):
    c = _backoff(lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName=session),
                 "AccessDenied")["Credentials"]
    return ctx.client("ssm", creds={
        "aws_access_key_id": c["AccessKeyId"],
        "aws_secret_access_key": c["SecretAccessKey"],
        "aws_session_token": c["SessionToken"],
    })


def _task_ids(ssm, window_id: str) -> list[str]:
    pages = ssm.get_paginator("describe_maintenance_window_tasks").paginate(WindowId=window_id)
    return [t["WindowTaskId"] for page in pages for t in page["Tasks"]]


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Registering a window task with a ServiceRoleArn needs iam:PassRole on that role: without it
    the call is refused and registers nothing; a twin caller holding PassRole registers it.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/sysman-maintenance-perm-console.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    ssm = ctx.client("ssm")

    runbook = ctx.unique_name("sim2real-xsvc-mwrb-")
    ssm.create_document(
        Name=runbook, DocumentType="Automation", DocumentFormat="JSON",
        Content=json.dumps({"schemaVersion": "0.3", "description": "Pauses one second.",
                            "mainSteps": [{"name": "pause", "action": "aws:sleep",
                                           "inputs": {"Duration": "PT1S"}}]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=runbook), "InvalidDocument"))

    # A window that only becomes active decades from now, so no task ever runs.
    window_id = ssm.create_maintenance_window(
        Name=ctx.unique_name("sim2real-xsvc-mw-"), Schedule="cron(0 3 ? * SUN *)",
        StartDate="2099-01-01T00:00:00Z", Duration=1, Cutoff=0,
        AllowUnassociatedTargets=False, Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["WindowId"]
    ctx.on_cleanup(_teardown(
        lambda: ssm.delete_maintenance_window(WindowId=window_id), "DoesNotExistException"))
    window_arn = f"arn:aws:ssm:{ctx.region}:{ctx.account}:maintenancewindow/{window_id}"

    _, service_arn = _role(ctx, iam, "mwsvc", {"Service": "ssm.amazonaws.com"}, [{
        "Effect": "Allow", "Action": "ssm:StartAutomationExecution", "Resource": "*"}])

    register = {"Effect": "Allow", "Action": "ssm:RegisterTaskWithMaintenanceWindow",
                "Resource": window_arn}
    me = {"AWS": f"arn:aws:iam::{ctx.account}:root"}
    bare_name, bare_arn = _role(ctx, iam, "mwbare", me, [register])
    _, pass_arn = _role(ctx, iam, "mwpass", me, [register, {
        "Effect": "Allow", "Action": "iam:PassRole", "Resource": service_arn}])

    def task_for(client):
        return client.register_task_with_maintenance_window(
            WindowId=window_id, TaskArn=runbook, TaskType="AUTOMATION",
            ServiceRoleArn=service_arn, Priority=1,
            TaskInvocationParameters={"Automation": {"DocumentVersion": "$DEFAULT"}},
            Name=ctx.unique_name("sim2real-xsvc-task-"))

    session = ctx.unique_name("sim2real-xsvc-s-")
    holder = _session_ssm(ctx, sts, pass_arn, session)
    task_id = _backoff(lambda: task_for(holder), "AccessDeniedException")["WindowTaskId"]
    ctx.on_cleanup(_teardown(
        lambda: ssm.deregister_task_from_maintenance_window(
            WindowId=window_id, WindowTaskId=task_id), "DoesNotExistException"))
    stored = ssm.get_maintenance_window_task(WindowId=window_id, WindowTaskId=task_id)
    assert stored["ServiceRoleArn"] == service_arn, (
        f"the registered task carries ServiceRoleArn {stored['ServiceRoleArn']!r}")

    bare = _session_ssm(ctx, sts, bare_arn, session)
    # Until the bare role's own grant propagates, the denial names the SSM action instead.
    for attempt in range(10):
        code, message = _refusal(lambda: task_for(bare))
        if "ssm:RegisterTaskWithMaintenanceWindow" not in message or attempt == 9:
            break
        time.sleep(min(2 ** attempt, 8))
    assert (code, message) == (
        "AccessDeniedException",
        f"User: arn:aws:sts::{ctx.account}:assumed-role/{bare_name}/{session} is not "
        f"authorized to perform: iam:PassRole on resource: {service_arn} because no "
        "identity-based policy allows the iam:PassRole action",
    ), f"registering without iam:PassRole answered {code!r}: {message!r}"
    assert _task_ids(ssm, window_id) == [task_id], (
        f"the window holds tasks {_task_ids(ssm, window_id)!r}, expected only the passed one")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
