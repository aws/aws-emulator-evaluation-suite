"""sdk-start-build-task-on-a-missing-project-rejected-while-the-override-reaches-a-real-build."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sdk-start-build-task-on-a-missing-project-rejected-while-the-override-reaches-a-real-build"
GROUP = "sdk-integration"
SERVICES = ["codebuild", "stepfunctions"]

_NO_PROJECT = "CodeBuild.ResourceNotFoundException"
# A small on-demand build provisions and finishes within a few minutes.
_BUILD_WAIT_S = 600
# An express state machine stays DELETING for a minute or more before it stops describing.
_MACHINE_WAIT_S = 420
_FINISHED = {"SUCCEEDED", "FAILED", "FAULT", "TIMED_OUT", "STOPPED"}
# The build passes only when MARKER holds the value the execution passed in.
_BUILDSPEC = """version: 0.2
phases:
  build:
    commands:
      - test "$MARKER" = "$EXPECTED"
      - echo "marker matched"
"""


def _guarded(fn, *gone: str):
    """Teardown calling ``fn``; it returns quietly only on the resource's own not-found codes."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; success means the refusal is missing."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call should have been refused, it returned {out!r}")


def _definition() -> str:
    """StartBuild with an environment override; a missing project has a catcher of its own."""
    def stop(label: str) -> dict:
        return {"Type": "Pass", "Result": label, "ResultPath": "$.lane", "End": True}

    return json.dumps({
        "StartAt": "Build",
        "States": {
            "Build": {
                "Type": "Task",
                "Resource": "arn:aws:states:::aws-sdk:codebuild:startBuild",
                "Parameters": {
                    "ProjectName.$": "$.project",
                    "EnvironmentVariablesOverride": [
                        {"Name": "MARKER", "Value.$": "$.marker", "Type": "PLAINTEXT"},
                        {"Name": "EXPECTED", "Value.$": "$.marker", "Type": "PLAINTEXT"},
                    ],
                },
                "ResultSelector": {"id.$": "$.Build.Id"},
                "ResultPath": "$.started",
                "Catch": [
                    {"ErrorEquals": [_NO_PROJECT], "ResultPath": "$.why", "Next": "NoProject"},
                    {"ErrorEquals": ["States.ALL"], "ResultPath": "$.why", "Next": "Other"},
                ],
                "Next": "Started",
            },
            "Started": stop("started"),
            "NoProject": stop("no-project"),
            "Other": stop("other"),
        },
    })


def _finished_build(cb, build_id: str) -> dict:
    deadline = time.monotonic() + _BUILD_WAIT_S
    pause = 2.0
    while True:
        build = cb.batch_get_builds(ids=[build_id])["builds"][0]
        if build["buildStatus"] in _FINISHED:
            return build
        if time.monotonic() > deadline:
            raise AssertionError(f"build still {build['buildStatus']!r} after {_BUILD_WAIT_S} s")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _halt_build(cb, build_id: str) -> None:
    """Stop the build unless it already finished, then wait until it reaches a final status."""
    if cb.batch_get_builds(ids=[build_id])["builds"][0]["buildStatus"] == "IN_PROGRESS":
        cb.stop_build(id=build_id)
    _finished_build(cb, build_id)


def _drop_machine(sfn, arn: str) -> None:
    """Delete the workflow, then read until it is gone so its role is removed after it."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + _MACHINE_WAIT_S
    pause = 2.0
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"the workflow still describes {_MACHINE_WAIT_S} s after its delete")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _start(sfn, machine: str, project: str, marker: str) -> dict:
    for attempt in range(8):
        res = sfn.start_sync_execution(stateMachineArn=machine, input=json.dumps(
            {"project": project, "marker": marker}))
        assert res["status"] == "SUCCEEDED", (
            f"each lane ends in a Pass state, yet the execution ended {res['status']!r}: "
            f"{res.get('error')!r} {res.get('cause')!r}")
        reply = json.loads(res["output"])
        # States.TaskFailed: the workflow role was not assumable yet while IAM propagates.
        if reply.get("why", {}).get("Error") != "States.TaskFailed" or attempt == 7:
            return reply
        time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _role(iam, name: str, principal: str, ctx) -> str:
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_guarded(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A workflow's CodeBuild StartBuild task naming a project that does not exist fails as
    CodeBuild.ResourceNotFoundException and the real project still lists only its earlier build,
    whose run saw the task's environment override, the only way that build succeeds.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/supported-services-awssdk.html
    """
    cb = ctx.client("codebuild")
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    base = ctx.unique_name("sim2real-xsvc-cbstart-")
    project = f"{base}-proj"
    missing = f"{base}-none"
    marker = f"marker-{base[-12:]}"

    build_role = _role(iam, f"{base}-cb", "codebuild.amazonaws.com", ctx)
    flow_role = _role(iam, f"{base}-sf", "states.amazonaws.com", ctx)

    project_arn = None
    for attempt in range(10):
        try:
            project_arn = cb.create_project(
                name=project,
                source={"type": "NO_SOURCE", "buildspec": _BUILDSPEC},
                artifacts={"type": "NO_ARTIFACTS"},
                environment={
                    "type": "LINUX_CONTAINER", "computeType": "BUILD_GENERAL1_SMALL",
                    "image": "aws/codebuild/amazonlinux-x86_64-standard:5.0",
                    "privilegedMode": False,
                    "environmentVariables": [
                        {"name": "MARKER", "value": "project-default", "type": "PLAINTEXT"},
                        {"name": "EXPECTED", "value": "unset", "type": "PLAINTEXT"},
                    ],
                },
                serviceRole=build_role,
                logsConfig={"cloudWatchLogs": {"status": "DISABLED"}, "s3Logs": {"status": "DISABLED"}},
                timeoutInMinutes=5,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["project"]["arn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInputException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))  # CodeBuild cannot assume a brand-new role at once
    ctx.on_cleanup(_guarded(lambda: cb.delete_project(name=project), "ResourceNotFoundException"))

    iam.put_role_policy(RoleName=f"{base}-sf", PolicyName="start-own-builds",
                        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
                            "Effect": "Allow", "Action": "codebuild:StartBuild",
                            "Resource": f"{project_arn.rsplit('/', 1)[0]}/{base}-*"}]}))
    ctx.on_cleanup(_guarded(
        lambda: iam.delete_role_policy(RoleName=f"{base}-sf", PolicyName="start-own-builds"),
        "NoSuchEntity"))

    machine = None
    for attempt in range(10):
        try:
            machine = sfn.create_state_machine(
                name=base, definition=_definition(), roleArn=flow_role, type="EXPRESS",
                tags=[{"key": "sim2real", "value": CHECK}])["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))  # a new role becomes assumable with no signal to poll
    ctx.on_cleanup(_guarded(lambda m=machine: _drop_machine(sfn, m), "StateMachineDoesNotExist"))

    # Positive control: the real project starts a build that sees the overridden variables.
    ok: dict = {}
    for attempt in range(8):
        ok = _start(sfn, machine, project, marker)
        if ok["lane"] == "started":
            break
        time.sleep(min(2 ** attempt, 10))  # the inline grant propagates with no signal to poll
    assert ok["lane"] == "started", f"the real project took lane {ok['lane']!r}: {ok.get('why')!r}"
    build_id = ok["started"]["id"]
    ctx.on_cleanup(_guarded(lambda b=build_id: _halt_build(cb, b), "ResourceNotFoundException"))
    build = _finished_build(cb, build_id)
    assert build["projectName"] == project, f"the started build belongs to {build['projectName']!r}"
    assert build["buildStatus"] == "SUCCEEDED", (
        f"the build ended {build['buildStatus']!r}; its phases were "
        f"{[(p['phaseType'], p.get('phaseStatus')) for p in build.get('phases', [])]!r}")
    env = {v["name"]: (v["value"], v["type"]) for v in build["environment"]["environmentVariables"]}
    assert env["MARKER"] == (marker, "PLAINTEXT"), f"the build ran with MARKER {env.get('MARKER')!r}"

    code, text = _refusal(lambda: cb.start_build(projectName=missing))
    assert code == "ResourceNotFoundException", f"a direct StartBuild of the missing project gave {code!r}"
    assert text.startswith("Project cannot be found: arn:") and text.endswith(f":project/{missing}"), (
        f"a direct StartBuild of the missing project answered {text!r}")

    refused = _start(sfn, machine, missing, marker)
    assert refused["lane"] == "no-project", (
        f"the missing project took lane {refused['lane']!r} with {refused.get('why')!r}")
    assert refused["why"]["Error"] == _NO_PROJECT, f"the caught error is {refused['why']['Error']!r}"
    lead = refused["why"]["Cause"].split(" (Service:")[0]
    assert lead.startswith("Project cannot be found: arn:") and lead.endswith(f":project/{missing}"), (
        f"the caught cause starts {lead!r}")
    assert "started" not in refused, f"the refused task still produced a result: {refused['started']!r}"

    ids = [i for page in cb.get_paginator("list_builds_for_project").paginate(projectName=project)
           for i in page["ids"]]
    assert ids == [build_id], f"the project lists builds {ids!r}; only the task's build was started"
    after = _refusal(lambda: cb.list_builds_for_project(projectName=missing))
    assert after[0] == "ResourceNotFoundException", (
        f"the refused task left something behind: listing the missing project's builds gave {after!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
