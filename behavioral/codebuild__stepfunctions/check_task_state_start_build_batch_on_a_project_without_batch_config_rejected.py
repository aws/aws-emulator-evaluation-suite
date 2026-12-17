"""task-state-start-build-batch-on-a-project-without-batch-config-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "task-state-start-build-batch-on-a-project-without-batch-config-rejected"
GROUP = "service-integration"
SERVICES = ["codebuild", "stepfunctions"]

_DONE = {"SUCCEEDED", "FAILED", "FAULT", "STOPPED", "TIMED_OUT"}


def _buildspec(token: str) -> str:
    """One batch leg whose only command passes when RUN_TOKEN carries this run's token."""
    return (
        "version: 0.2\n"
        "batch:\n"
        "  build-list:\n"
        "    - identifier: leg\n"
        "phases:\n"
        "  build:\n"
        "    commands:\n"
        f'      - test "$RUN_TOKEN" = "{token}"\n'
        '      - echo "token matched"\n'
    )


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _cap(ctx, wanted: float, margin: float = 60.0) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - margin))


def _role(ctx, iam, service: str, actions: list, resource: str) -> str:
    """A role ``service`` assumes, with one inline statement granting ``actions`` on ``resource``."""
    name = ctx.unique_name("sim2real-xsvc-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": actions, "Resource": resource}]}
    iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline"),
                             "NoSuchEntity"))
    return arn


def _retry_propagation(fn, codes: tuple):
    """Call ``fn`` until a just-created role stops being refused; at most 10 attempts."""
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _settle_batch(cb, batch_id: str) -> None:
    """Stop the batch unless it already ended, wait for a terminal status, then delete it."""
    found = cb.batch_get_build_batches(ids=[batch_id])["buildBatches"]
    if not found:
        return
    if found[0]["buildBatchStatus"] not in _DONE:
        cb.stop_build_batch(id=batch_id)
    deadline = time.monotonic() + 45
    while cb.batch_get_build_batches(ids=[batch_id])["buildBatches"][0]["buildBatchStatus"] not in _DONE:
        if time.monotonic() > deadline:
            raise AssertionError("build batch not terminal 45 s after StopBuildBatch")
        time.sleep(2)
    cb.delete_build_batch(id=batch_id)


def _drop_state_machine(sfn, arn: str) -> None:
    """Delete the state machine and wait until it reads DELETING or is gone, before its role goes."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        try:
            if sfn.describe_state_machine(stateMachineArn=arn)["status"] == "DELETING":
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        time.sleep(2)
    raise AssertionError("state machine neither DELETING nor gone 30 s after DeleteStateMachine")


def _execute(ctx, sfn, sm_arn: str, token: str) -> dict:
    exe = sfn.start_execution(
        stateMachineArn=sm_arn, name=ctx.unique_name("sim2real-run-"),
        input=json.dumps({"token": token}),
    )["executionArn"]
    deadline = time.monotonic() + _cap(ctx, 120)
    while (desc := sfn.describe_execution(executionArn=exe))["status"] == "RUNNING":
        if time.monotonic() > deadline:
            raise AssertionError("execution still RUNNING after its wait")
        time.sleep(1)
    assert desc["status"] == "SUCCEEDED", (
        f"execution ended {desc['status']!r}: {desc.get('error')!r} {desc.get('cause')!r}"
    )
    return json.loads(desc["output"])


def _batches(cb, project: str) -> list:
    return [i for page in cb.get_paginator("list_build_batches_for_project").paginate(
        projectName=project) for i in page["ids"]]


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A codebuild:startBuildBatch task on a project with no batch configuration fails with CodeBuild's
    refusal, caught as CodeBuild.InvalidInputException, and starts no batch; once the project gets a
    batch configuration the identical execution starts one that succeeds.
    """
    sfn = ctx.client("stepfunctions")
    cb = ctx.client("codebuild")
    iam = ctx.client("iam")
    token = ctx.unique_name("tok-")
    project = ctx.unique_name("sim2real-xsvc-nobatch-")

    build_role = _role(ctx, iam, "codebuild.amazonaws.com",
                       ["codebuild:StartBuild", "codebuild:StopBuild", "codebuild:RetryBuild"], "*")
    partition = build_role.split(":")[1]
    project_arn = f"arn:{partition}:codebuild:{ctx.region}:{ctx.account}:project/{project}"
    flow_role = _role(ctx, iam, "states.amazonaws.com", ["codebuild:StartBuildBatch"], project_arn)

    created = _retry_propagation(lambda: cb.create_project(
        name=project,
        source={"type": "NO_SOURCE", "buildspec": _buildspec(token)},
        artifacts={"type": "NO_ARTIFACTS"},
        environment={
            "type": "LINUX_CONTAINER",
            "image": "aws/codebuild/amazonlinux-x86_64-standard:5.0",
            "computeType": "BUILD_GENERAL1_SMALL",
            "privilegedMode": False,
        },
        serviceRole=build_role,
        logsConfig={"cloudWatchLogs": {"status": "DISABLED"}, "s3Logs": {"status": "DISABLED"}},
        tags=[{"key": "sim2real", "value": CHECK}],
    ), ("InvalidInputException",))["project"]
    ctx.on_cleanup(_teardown(lambda: cb.delete_project(name=project), "ResourceNotFoundException"))
    assert created["arn"] == project_arn, f"project ARN was {created['arn']!r}"
    assert "buildBatchConfig" not in created, f"project carries {created.get('buildBatchConfig')!r}"

    definition = {
        "StartAt": "Batch",
        "States": {
            "Batch": {
                "Type": "Task",
                "Resource": f"arn:{partition}:states:::codebuild:startBuildBatch",
                "Parameters": {
                    "ProjectName": project,
                    "EnvironmentVariablesOverride": [
                        {"Name": "RUN_TOKEN", "Type": "PLAINTEXT", "Value.$": "$.token"}],
                },
                "ResultSelector": {"id.$": "$.BuildBatch.Id"},
                "Catch": [{"ErrorEquals": ["States.ALL"], "ResultPath": "$.caught", "Next": "Refused"}],
                "End": True,
            },
            "Refused": {"Type": "Pass", "End": True},
        },
    }
    sm_name = ctx.unique_name("sim2real-xsvc-sm-")
    sm_arn = _retry_propagation(lambda: sfn.create_state_machine(
        name=sm_name, definition=json.dumps(definition), roleArn=flow_role, type="STANDARD",
        tags=[{"key": "sim2real", "value": CHECK}],
    ), ("AccessDeniedException",))["stateMachineArn"]
    ctx.on_cleanup(lambda a=sm_arn: _drop_state_machine(sfn, a))

    refused = _execute(ctx, sfn, sm_arn, token)
    caught = refused.get("caught")
    assert caught is not None and "id" not in refused, f"the task was not refused: {refused!r}"
    assert caught["Error"] == "CodeBuild.InvalidInputException", f"caught {caught!r}"
    cause = caught["Cause"]
    assert "BatchConfig must be configured on the project to use the BuildBatch feature" in cause, (
        f"cause was {cause!r}"
    )
    assert "InvalidInputException" in cause, f"cause was {cause!r}"
    assert _batches(cb, project) == [], "a refused startBuildBatch task left a batch on the project"

    cb.update_project(
        name=project,
        buildBatchConfig={"serviceRole": build_role, "combineArtifacts": False, "timeoutInMins": 15},
    )
    started = _execute(ctx, sfn, sm_arn, token)
    assert "caught" not in started, f"with a batch configuration the task still failed: {started!r}"
    batch_id = started["id"]
    ctx.on_cleanup(lambda b=batch_id: _settle_batch(cb, b))
    assert re.fullmatch(rf"{re.escape(project)}:[0-9a-f-]{{36}}", batch_id), (
        f"task output carried batch id {batch_id!r}"
    )
    assert _batches(cb, project) == [batch_id], "the project does not list exactly the task's batch"

    deadline = time.monotonic() + _cap(ctx, 900)
    pause = 2.0
    while True:
        status = cb.batch_get_build_batches(ids=[batch_id])["buildBatches"][0]["buildBatchStatus"]
        if status in _DONE or time.monotonic() > deadline:
            break
        time.sleep(pause)  # backs off: a batch leg provisions and runs for minutes
        pause = min(pause * 2, 10.0)
    assert status == "SUCCEEDED", f"the batch started after the fix ended {status!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
