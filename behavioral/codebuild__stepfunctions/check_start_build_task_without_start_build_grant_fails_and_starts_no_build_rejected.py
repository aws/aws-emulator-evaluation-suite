"""start-build-task-without-start-build-grant-fails-and-starts-no-build-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-build-task-without-start-build-grant-fails-and-starts-no-build-rejected"
GROUP = "cross-service"
SERVICES = ["codebuild", "stepfunctions"]

# A build id is the project name, a colon and a lowercase UUID.
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"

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


def _start_one(ctx, sfn, machine: str, payload: dict) -> dict:
    """Execute; a start denied only because a new grant has not propagated is retried."""
    for attempt in range(6):
        done = _execute(ctx, sfn, machine, payload)
        if done["status"] == "SUCCEEDED" or attempt == 5:
            return done
        time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _builds_of(cb, project: str) -> dict:
    ids = cb.list_builds_for_project(projectName=project).get("ids", [])
    if not ids:
        return {}
    return {b["id"]: b for b in cb.batch_get_builds(ids=ids)["builds"]}


def _split_cause(cause: str):
    """``(sentence, trailer fields)`` of a service-exception cause: ``<text> (K: v; K: v)``."""
    sentence, sep, trailer = cause.partition(" (Service: ")
    assert sep and trailer.endswith(")"), f"cause has no service trailer: {cause!r}"
    fields = {}
    for part in ("Service: " + trailer[:-1]).split("; "):
        key, _, value = part.partition(": ")
        fields[key] = value
    return sentence, fields


def _payload_of(build: dict):
    env = {v["name"]: v["value"] for v in build["environment"]["environmentVariables"]}
    return env.get("PAYLOAD")


@tags("axis:rejection", "cap:c3", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A startBuild task whose execution role lacks codebuild:StartBuild fails with the CodeBuild
    access-denied error and starts no build; the same machine starts one once the grant is added.
    """
    iam, cb, sfn = ctx.client("iam"), ctx.client("codebuild"), ctx.client("stepfunctions")

    build_role = _make_role(ctx, iam, "codebuild.amazonaws.com", None)
    partition = build_role.split(":")[1]
    project = _make_project(ctx, cb, build_role)
    project_arn = f"arn:{partition}:codebuild:{ctx.region}:{ctx.account}:project/{project}"

    def grant(*actions: str) -> dict:
        return {"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": list(actions), "Resource": project_arn}]}

    granted_role = _make_role(ctx, iam, "states.amazonaws.com", grant("codebuild:StartBuild"))
    starved_role = _make_role(ctx, iam, "states.amazonaws.com", grant("codebuild:BatchGetBuilds"))
    definition = {
        "StartAt": "Kick",
        "States": {"Kick": {
            "Type": "Task",
            "Resource": f"arn:{partition}:states:::codebuild:startBuild",
            "Parameters": {
                "ProjectName.$": "$.project",
                "EnvironmentVariablesOverride": [
                    {"Name": "PAYLOAD", "Type": "PLAINTEXT", "Value.$": "$.mark"}],
            },
            "End": True,
        }},
    }
    granted = _make_machine(ctx, sfn, granted_role, definition)
    starved = _make_machine(ctx, sfn, starved_role, definition)

    good_mark, denied_mark, later_mark = (ctx.unique_name(p) for p in ("g", "d", "l"))
    control = _start_one(ctx, sfn, granted, {"project": project, "mark": good_mark})
    assert control["status"] == "SUCCEEDED", (
        f"the granted machine ended {control['status']!r}: {control.get('cause')!r}"
    )
    control_build = json.loads(control["output"])["Build"]["Id"]
    build_id_form = rf"{re.escape(project)}:{_UUID}"
    assert re.fullmatch(build_id_form, control_build), (
        f"the control build id has shape {control_build!r}; expected <project>:<uuid>"
    )

    denied = _execute_assumed(ctx, sfn, starved, {"project": project, "mark": denied_mark})
    assert denied["status"] == "FAILED", f"the starved machine ended {denied['status']!r}"
    assert denied.get("error") == "CodeBuild.AWSCodeBuildException", (
        f"the starved machine failed with error {denied.get('error')!r}"
    )
    sentence, fields = _split_cause(denied.get("cause") or "")
    request_id = fields.pop("Request ID", "")
    assert len(request_id) >= 16, f"cause trailer carries a request id of shape {request_id!r}"
    assert fields == {"Service": "AWSCodeBuild", "Status Code": "403",
                      "Error Code": "AccessDeniedException", "Proxy": "null"}, (
        f"cause trailer was {fields!r}"
    )
    # The session name is minted per execution; everything else is built from this run.
    principal = sentence.split(" ", 2)[1]
    session = principal.rsplit("/", 1)[-1]
    assert session.isalnum(), f"assumed-role session name has shape {session!r}"
    role_name = starved_role.split("/")[-1]
    assert sentence == (
        f"User: arn:{partition}:sts::{ctx.account}:assumed-role/{role_name}/{session} is not "
        f"authorized to perform: codebuild:StartBuild on resource: {project_arn} because no "
        "identity-based policy allows the codebuild:StartBuild action"
    ), f"cause sentence was {sentence!r}"

    builds = _builds_of(cb, project)
    assert sorted(builds) == [control_build], (
        f"the project holds {len(builds)} build(s) after the denied start; expected only the control"
    )
    assert _payload_of(builds[control_build]) == good_mark, "the control build lost its override"

    iam.put_role_policy(
        RoleName=role_name, PolicyName="grant",
        PolicyDocument=json.dumps(grant("codebuild:BatchGetBuilds", "codebuild:StartBuild")),
    )
    repaired = _start_one(ctx, sfn, starved, {"project": project, "mark": later_mark})
    assert repaired["status"] == "SUCCEEDED", (
        f"after the grant the machine ended {repaired['status']!r}: {repaired.get('cause')!r}"
    )
    later_build = json.loads(repaired["output"])["Build"]["Id"]
    assert re.fullmatch(build_id_form, later_build) and later_build != control_build, (
        f"the repaired build id has shape {later_build!r}; expected a new <project>:<uuid>"
    )
    for build_id in (control_build, later_build):
        done = _finished_build(ctx, cb, build_id)
        assert done["buildStatus"] == "SUCCEEDED", f"a started build ended {done['buildStatus']!r}"
    marks = {_payload_of(b) for b in _builds_of(cb, project).values()}
    assert marks == {good_mark, later_mark}, (
        f"the project's builds carry {len(marks)} override(s); the denied input must be absent"
    )
    # A deleted state machine reads DELETING for a while; its role outlives it.
    _delete_machines(ctx, sfn, [granted, starved], 240.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
