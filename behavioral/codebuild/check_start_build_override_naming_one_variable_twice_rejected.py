"""start-build-override-naming-one-variable-twice-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-build-override-naming-one-variable-twice-rejected"
GROUP = "environment"
SERVICES = ["codebuild"]

_IMAGE = "aws/codebuild/standard:7.0"
_TAG = "override-duplicate-name"

_BUILDSPEC = """version: 0.2
env:
  exported-variables:
    - PICKED
    - SECOND
phases:
  build:
    commands:
      - export PICKED="$PICKED"
"""


def _teardown(undo, *gone: str):
    """Run ``undo`` at cleanup; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


def _remove_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _service_role(ctx) -> str:
    """A role only CodeBuild may assume; a build with no source, logs or artifacts needs no grant."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-cb-dupvar-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": _TAG}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _remove_role(iam, role), "NoSuchEntity"))
    return arn


def _create_project(cb, args: dict) -> None:
    """CreateProject, waiting out a new role that CodeBuild cannot assume yet."""
    delay = 2.0
    for attempt in range(10):
        try:
            cb.create_project(**args)
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidInputException" or "sts:AssumeRole" not in err["Message"]:
                raise
            if attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 10.0)


def _bounded(ctx, want_s: float) -> float:
    left = ctx.time_left()
    return want_s if left is None else max(0.0, min(want_s, left - 30.0))


def _finish(ctx, cb, build_id: str, want_s: float) -> dict:
    """BatchGetBuilds until the build is complete; raises once the wait runs out."""
    deadline = time.monotonic() + _bounded(ctx, want_s)
    while True:
        build = cb.batch_get_builds(ids=[build_id])["builds"][0]
        if build["buildComplete"]:
            return build
        if time.monotonic() >= deadline:
            raise AssertionError(f"build still {build['buildStatus']!r} after the wait; "
                                 f"phases={[p['phaseType'] for p in build.get('phases', [])]!r}")
        time.sleep(2)


def _stop_and_settle(ctx, cb, build_id: str) -> None:
    """Stop a build still running and wait for it to end, so its role outlives it."""
    if not cb.batch_get_builds(ids=[build_id])["builds"][0]["buildComplete"]:
        cb.stop_build(id=build_id)
    _finish(ctx, cb, build_id, 120)


def _start(ctx, cb, project: str, overrides: list) -> str:
    build_id = cb.start_build(projectName=project,
                              environmentVariablesOverride=overrides)["build"]["id"]
    ctx.on_cleanup(lambda: _stop_and_settle(ctx, cb, build_id))
    return build_id


def _refusal(ctx, cb, project: str, overrides: list) -> tuple:
    """(code, message) StartBuild answers; a build it starts instead fails the check."""
    try:
        build_id = _start(ctx, cb, project, overrides)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"StartBuild accepted the override and started a build "
                         f"({len(build_id)}-character id)")


def _plain(name: str, value: str) -> dict:
    return {"name": name, "value": value, "type": "PLAINTEXT"}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """StartBuild refuses an environmentVariablesOverride that names one variable twice and
    starts no build, while the same override with distinct names starts and resolves both.

    Reference: https://docs.aws.amazon.com/codebuild/latest/APIReference/API_StartBuild.html
    """
    cb = ctx.client("codebuild")
    role_arn = _service_role(ctx)
    name = ctx.unique_name("sim2real-cb-dupvar-")
    _create_project(cb, {
        "name": name,
        "source": {"type": "NO_SOURCE", "buildspec": _BUILDSPEC},
        "artifacts": {"type": "NO_ARTIFACTS"},
        "environment": {"type": "LINUX_CONTAINER", "image": _IMAGE,
                        "computeType": "BUILD_GENERAL1_SMALL"},
        "serviceRole": role_arn,
        "timeoutInMinutes": 10,
        "logsConfig": {"cloudWatchLogs": {"status": "DISABLED"}},
        "tags": [{"key": "sim2real", "value": _TAG}],
    })
    ctx.on_cleanup(_teardown(lambda: cb.delete_project(name=name), "ResourceNotFoundException"))

    got = _refusal(ctx, cb, name, [_plain("PICKED", "first"), _plain("PICKED", "second")])
    want = ("InvalidInputException", "EnvironmentVariable name cannot be duplicated")
    assert got == want, (
        f"an override naming PICKED twice was answered {got!r}")

    control = _start(ctx, cb, name, [_plain("PICKED", "first"), _plain("SECOND", "second")])
    build = _finish(ctx, cb, control, 600)
    assert build["buildStatus"] == "SUCCEEDED", (
        f"the control build ended {build['buildStatus']!r}, expected SUCCEEDED")
    exported = {v["name"]: v["value"] for v in build.get("exportedEnvironmentVariables", [])}
    assert exported == {"PICKED": "first", "SECOND": "second"}, (
        f"the control build exported {exported!r}, expected PICKED=first and SECOND=second")

    ids = [i for page in cb.get_paginator("list_builds_for_project").paginate(projectName=name)
           for i in page["ids"]]
    assert ids == [control], (
        f"the project lists {len(ids)} build(s), expected only the control build; "
        f"the refused start must leave none")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
