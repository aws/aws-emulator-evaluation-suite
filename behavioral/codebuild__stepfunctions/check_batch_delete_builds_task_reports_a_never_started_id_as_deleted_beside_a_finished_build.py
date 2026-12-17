"""batch-delete-builds-task-reports-a-never-started-id-as-deleted-beside-a-finished-build."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-delete-builds-task-reports-a-never-started-id-as-deleted-beside-a-finished-build"
GROUP = "cross-service"
SERVICES = ["codebuild", "stepfunctions"]

# A build id is the project name, a colon and a lowercase UUID.
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"

_BUILD_TERMINAL = {"SUCCEEDED", "FAILED", "FAULT", "STOPPED", "TIMED_OUT"}
_RUN_TERMINAL = {"SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED"}

_BUILDSPEC = """version: 0.2
phases:
  build:
    commands:
      - mkdir -p out
      - test -d out
"""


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


def _deadline(ctx, wanted_s: float) -> float:
    left = ctx.time_left()
    cap = wanted_s if left is None else max(5.0, min(wanted_s, left - 45.0))
    return time.monotonic() + cap


def _make_role(ctx, iam, service: str, policy: dict | None) -> str:
    name = ctx.unique_name("sim2real-xsvc-cbsf-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": service},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if policy is not None:
        iam.put_role_policy(RoleName=name, PolicyName="grant", PolicyDocument=json.dumps(policy))
        ctx.on_cleanup(_teardown(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="grant"), "NoSuchEntity"))
    return arn


def _settle_builds(cb, project: str, budget_s: float) -> None:
    """Stop any unfinished build of ``project`` and wait until every one is terminal."""
    ids = cb.list_builds_for_project(projectName=project).get("ids", [])
    if not ids:
        return
    for build in cb.batch_get_builds(ids=ids)["builds"]:
        if build["buildStatus"] not in _BUILD_TERMINAL:
            cb.stop_build(id=build["id"])
    deadline = time.monotonic() + budget_s
    while True:
        open_ = [b["id"] for b in cb.batch_get_builds(ids=ids)["builds"]
                 if b["buildStatus"] not in _BUILD_TERMINAL]
        if not open_:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{len(open_)} build(s) still running after {budget_s}s")
        time.sleep(2)


def _make_project(ctx, cb, role_arn: str) -> str:
    name = ctx.unique_name("sim2real-xsvc-cbsf-")[:150]
    spec = dict(
        name=name,
        source={"type": "NO_SOURCE", "buildspec": _BUILDSPEC},
        artifacts={"type": "NO_ARTIFACTS"},
        environment={"type": "LINUX_CONTAINER", "image": "aws/codebuild/standard:7.0",
                     "computeType": "BUILD_GENERAL1_SMALL", "privilegedMode": False},
        serviceRole=role_arn,
        logsConfig={"cloudWatchLogs": {"status": "DISABLED"}, "s3Logs": {"status": "DISABLED"}},
        timeoutInMinutes=5,
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    for attempt in range(10):
        try:
            cb.create_project(**spec)
            break
        except ClientError as exc:
            # A fresh service role is refused until CodeBuild can assume it.
            if exc.response["Error"]["Code"] != "InvalidInputException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))

    def drop() -> None:
        _settle_builds(cb, name, 40.0)
        cb.delete_project(name=name)

    ctx.on_cleanup(_teardown(drop, "ResourceNotFoundException"))
    return name


def _delete_machines(ctx, sfn, arns: list, budget_s: float) -> None:
    """Delete every machine, then wait until none is describable: each reads DELETING first."""
    for arn in arns:
        sfn.delete_state_machine(stateMachineArn=arn)
    deadline = _deadline(ctx, budget_s)
    pending = list(arns)
    while pending:
        still = []
        for arn in pending:
            try:
                sfn.describe_state_machine(stateMachineArn=arn)
                still.append(arn)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
                    raise
        pending = still
        if pending and time.monotonic() > deadline:
            raise AssertionError(f"{len(pending)} state machine(s) still describable after delete")
        if pending:
            time.sleep(2)


def _make_machine(ctx, sfn, role_arn: str, definition: dict) -> str:
    name = ctx.unique_name("sim2real-xsvc-cbsf-")[:80]
    arn = None
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # The execution role is not assumable by Step Functions until IAM propagates it.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))

    ctx.on_cleanup(_teardown(lambda: _delete_machines(ctx, sfn, [arn], 30.0),
                             "StateMachineDoesNotExist"))
    return arn


def _execute(ctx, sfn, machine: str, payload: dict) -> dict:
    run_arn = sfn.start_execution(
        stateMachineArn=machine, name=ctx.unique_name("run-")[:80], input=json.dumps(payload),
    )["executionArn"]
    deadline = _deadline(ctx, 120.0)
    while True:
        desc = sfn.describe_execution(executionArn=run_arn)
        if desc["status"] in _RUN_TERMINAL:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still {desc['status']!r} at its deadline")
        time.sleep(2)


# Step Functions can refuse a new role for a while after it first worked; nothing ran then.
_UNASSUMED = "The principal states.amazonaws.com is not authorized to assume the provided role."


def _execute_assumed(ctx, sfn, machine: str, payload: dict) -> dict:
    """Execute, retrying only an execution refused because the role is not yet assumable."""
    for attempt in range(6):
        done = _execute(ctx, sfn, machine, payload)
        unassumed = done["status"] == "FAILED" and (done.get("cause") or "").startswith(_UNASSUMED)
        if not unassumed or attempt == 5:
            return done
        time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _finished_build(ctx, cb, build_id: str) -> dict:
    deadline = _deadline(ctx, 240.0)
    while True:
        build = cb.batch_get_builds(ids=[build_id])["builds"][0]
        if build["buildStatus"] in _BUILD_TERMINAL:
            return build
        if time.monotonic() > deadline:
            raise AssertionError(f"build still {build['buildStatus']!r} at its deadline")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A batchDeleteBuilds task given a finished build and a never-started id of the same project
    answers both ids as deleted by ARN, with nothing not deleted, and CodeBuild then no longer finds
    the finished build (a never-started id has no state to read back).
    """
    iam, cb, sfn = ctx.client("iam"), ctx.client("codebuild"), ctx.client("stepfunctions")

    build_role = _make_role(ctx, iam, "codebuild.amazonaws.com", None)
    partition = build_role.split(":")[1]
    project = _make_project(ctx, cb, build_role)
    project_arn = f"arn:{partition}:codebuild:{ctx.region}:{ctx.account}:project/{project}"

    run_role = _make_role(ctx, iam, "states.amazonaws.com", {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow",
                       "Action": ["codebuild:StartBuild", "codebuild:BatchDeleteBuilds"],
                       "Resource": project_arn}],
    })
    task = f"arn:{partition}:states:::codebuild"
    machine = _make_machine(ctx, sfn, run_role, {
        "StartAt": "Mode",
        "States": {
            "Mode": {"Type": "Choice", "Default": "Start",
                     "Choices": [{"Variable": "$.mode", "StringEquals": "delete", "Next": "Drop"}]},
            "Start": {"Type": "Task", "Resource": f"{task}:startBuild", "End": True,
                      "Parameters": {"ProjectName.$": "$.project"}},
            "Drop": {"Type": "Task", "Resource": f"{task}:batchDeleteBuilds", "End": True,
                     "Parameters": {"Ids.$": "$.ids"}},
        },
    })

    for attempt in range(6):
        started = _execute(ctx, sfn, machine, {"mode": "start", "project": project})
        if started["status"] == "SUCCEEDED" or attempt == 5:
            break
        time.sleep(min(2 ** attempt, 10))
    assert started["status"] == "SUCCEEDED", (
        f"the start execution ended {started['status']!r}: {started.get('cause')!r}"
    )
    real = json.loads(started["output"])["Build"]["Id"]
    assert re.fullmatch(rf"{re.escape(project)}:{_UUID}", real), (
        f"the started build id has shape {real!r}; expected <project>:<uuid>"
    )
    build = _finished_build(ctx, cb, real)
    assert build["buildStatus"] == "SUCCEEDED", f"the build ended {build['buildStatus']!r}"

    # Same project and id form as a real build, but no build ever ran under it.
    unknown = f"{project}:{uuid.uuid4()}"
    dropped = _execute_assumed(ctx, sfn, machine, {"mode": "delete", "ids": [real, unknown]})
    assert dropped["status"] == "SUCCEEDED", (
        f"the delete execution ended {dropped['status']!r}: {dropped.get('cause')!r}"
    )
    answer = json.loads(dropped["output"])
    assert set(answer) == {"BuildsDeleted", "BuildsNotDeleted", "SdkHttpMetadata",
                           "SdkResponseMetadata"}, f"the task output has keys {sorted(answer)!r}"
    assert answer["SdkHttpMetadata"]["HttpStatusCode"] == 200, (
        f"the delete answered HTTP {answer['SdkHttpMetadata']['HttpStatusCode']!r}"
    )
    build_arn = f"arn:{partition}:codebuild:{ctx.region}:{ctx.account}:build/"
    assert sorted(answer["BuildsDeleted"]) == sorted([build_arn + real, build_arn + unknown]), (
        f"BuildsDeleted holds {len(answer['BuildsDeleted'])} entr(y/ies): "
        f"{answer['BuildsDeleted']!r}; expected the ARNs of both ids"
    )
    assert answer["BuildsNotDeleted"] == [], (
        f"BuildsNotDeleted was {answer['BuildsNotDeleted']!r}"
    )

    deadline = _deadline(ctx, 60.0)
    while True:
        gone = cb.batch_get_builds(ids=[real])
        listed = cb.list_builds_for_project(projectName=project).get("ids", [])
        if gone["builds"] == [] and gone["buildsNotFound"] == [real] and listed == []:
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"after the delete the build reads as {len(gone['builds'])} build(s), "
                f"not found {gone['buildsNotFound']!r}, and the project lists {len(listed)}"
            )
        time.sleep(2)
    # A deleted state machine reads DELETING for a while; its role outlives it.
    _delete_machines(ctx, sfn, [machine], 240.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
