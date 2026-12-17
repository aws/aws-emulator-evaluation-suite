"""start-build-task-override-reaches-the-build-it-starts."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-build-task-override-reaches-the-build-it-starts"
GROUP = "cross-service"
SERVICES = ["codebuild", "stepfunctions"]

_BUILD_TERMINAL = {"SUCCEEDED", "FAILED", "FAULT", "STOPPED", "TIMED_OUT"}
_RUN_TERMINAL = {"SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED"}

# The build joins the override it was handed with its own build id and exports the result.
_BUILDSPEC = """version: 0.2
env:
  exported-variables:
    - JOINED
phases:
  build:
    commands:
      - JOINED="$(printf '%s|%s' "$PAYLOAD" "$CODEBUILD_BUILD_ID")"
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


def _finished_build(ctx, cb, build_id: str) -> dict:
    deadline = _deadline(ctx, 240.0)
    while True:
        build = cb.batch_get_builds(ids=[build_id])["builds"][0]
        if build["buildStatus"] in _BUILD_TERMINAL:
            return build
        if time.monotonic() > deadline:
            raise AssertionError(f"build still {build['buildStatus']!r} at its deadline")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A startBuild task passes its environment override, built from the execution input, to
    the build it starts: the build runs with it, and the task output names that same build.
    """
    iam, cb, sfn = ctx.client("iam"), ctx.client("codebuild"), ctx.client("stepfunctions")

    build_role = _make_role(ctx, iam, "codebuild.amazonaws.com", None)
    partition = build_role.split(":")[1]
    project = _make_project(ctx, cb, build_role)
    project_arn = f"arn:{partition}:codebuild:{ctx.region}:{ctx.account}:project/{project}"

    run_role = _make_role(ctx, iam, "states.amazonaws.com", {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "codebuild:StartBuild",
                       "Resource": project_arn}],
    })
    machine = _make_machine(ctx, sfn, run_role, {
        "StartAt": "Kick",
        "States": {"Kick": {
            "Type": "Task",
            "Resource": f"arn:{partition}:states:::codebuild:startBuild",
            "Parameters": {
                "ProjectName.$": "$.project",
                "EnvironmentVariablesOverride": [{
                    "Name": "PAYLOAD", "Type": "PLAINTEXT",
                    "Value.$": "States.Format('{}-{}', $.left, $.right)",
                }],
            },
            "End": True,
        }},
    })

    left, right = ctx.unique_name("l"), ctx.unique_name("r")
    # The new inline grant may not be in force for the first execution; retry a denied start.
    for attempt in range(6):
        done = _execute(ctx, sfn, machine, {"project": project, "left": left, "right": right})
        if done["status"] == "SUCCEEDED" or attempt == 5:
            break
        time.sleep(min(2 ** attempt, 10))
    assert done["status"] == "SUCCEEDED", (
        f"execution ended {done['status']!r}: {done.get('error')!r} {done.get('cause')!r}"
    )
    started = json.loads(done["output"])["Build"]
    build_id = started["Id"]
    assert started["ProjectName"] == project, (
        f"task output names project {started['ProjectName']!r}, expected the check's project"
    )
    assert build_id.startswith(f"{project}:"), f"task output build id has shape {build_id!r}"

    listed = cb.list_builds_for_project(projectName=project).get("ids", [])
    assert listed == [build_id], (
        f"the project lists {len(listed)} build(s); expected only the one the task started"
    )

    build = _finished_build(ctx, cb, build_id)
    assert build["buildStatus"] == "SUCCEEDED", f"build ended {build['buildStatus']!r}"
    overrides = {v["name"]: v["value"] for v in build["environment"]["environmentVariables"]}
    assert overrides.get("PAYLOAD") == f"{left}-{right}", (
        f"build environment carries PAYLOAD={overrides.get('PAYLOAD')!r}, "
        f"expected {left + '-' + right!r}"
    )
    exported = {v["name"]: v.get("value") for v in build.get("exportedEnvironmentVariables", [])}
    assert exported == {"JOINED": f"{left}-{right}|{build_id}"}, (
        f"build exported {exported!r}; expected the override joined with its own build id"
    )
    # A deleted state machine reads DELETING for a while; its role outlives it.
    _delete_machines(ctx, sfn, [machine], 240.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
