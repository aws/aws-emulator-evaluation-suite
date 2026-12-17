"""start-build-unknown-compute-type-override-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-build-unknown-compute-type-override-rejected"
GROUP = "validation"
SERVICES = ["codebuild"]

_IMAGE = "aws/codebuild/amazonlinux2-x86_64-standard:5.0"
_SPEC = "version: 0.2\nphases:\n  build:\n    commands:\n      - echo override\n"
_PROJECT_COMPUTE = "BUILD_GENERAL1_SMALL"
_LEGAL_OVERRIDE = "BUILD_GENERAL1_MEDIUM"
_UNKNOWN_OVERRIDE = "BUILD_GENERAL1_TINY"
_TERMINAL = {"SUCCEEDED", "FAILED", "FAULT", "TIMED_OUT", "STOPPED"}


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises naming what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused, but it returned {got!r}")


def _drop(undo, *gone: str):
    """Cleanup that runs ``undo`` and treats only the named not-found codes as already done."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return go


def _role(ctx, iam) -> str:
    """A role CodeBuild may assume; the build writes no logs, reports or artifacts."""
    name = ctx.unique_name("sim2real-cb-ovr-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_drop(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _finish(cb, build_id: str) -> dict:
    """Poll the build until it reaches a terminal status."""
    deadline = time.monotonic() + 600
    pause = 2.0
    while True:
        build = cb.batch_get_builds(ids=[build_id])["builds"][0]
        if build["buildStatus"] in _TERMINAL:
            return build
        if time.monotonic() > deadline:
            raise AssertionError(f"build still {build['buildStatus']!r} after 600 s")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _settle(cb, build_id: str) -> None:
    """Cleanup: stop the build if it still runs, wait for it to end, then delete it."""
    build = cb.batch_get_builds(ids=[build_id])["builds"][0]
    if build["buildStatus"] not in _TERMINAL:
        cb.stop_build(id=build_id)
        _finish(cb, build_id)
    gone = cb.batch_delete_builds(ids=[build_id])
    assert not gone.get("buildsNotDeleted"), f"build not deleted: {gone['buildsNotDeleted']!r}"


def _builds(cb, project: str) -> list[str]:
    pages = cb.get_paginator("list_builds_for_project").paginate(projectName=project)
    return [i for page in pages for i in page["ids"]]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """StartBuild refuses a computeTypeOverride naming no compute type with InvalidInputException
    and starts no build; the same call with a real compute type runs a build on that compute type.
    """
    cb = ctx.client("codebuild")
    role_arn = _role(ctx, ctx.client("iam"))
    project = ctx.unique_name("sim2real-cb-ovr-proj-")
    # A fresh role becomes assumable by CodeBuild on its own clock; only that refusal retries.
    for attempt in range(10):
        try:
            cb.create_project(
                name=project, source={"type": "NO_SOURCE", "buildspec": _SPEC},
                artifacts={"type": "NO_ARTIFACTS"},
                environment={"type": "LINUX_CONTAINER", "image": _IMAGE,
                             "computeType": _PROJECT_COMPUTE},
                logsConfig={"cloudWatchLogs": {"status": "DISABLED"}},
                serviceRole=role_arn, tags=[{"key": "sim2real", "value": CHECK}])
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if not (err["Code"] == "InvalidInputException" and "sts:AssumeRole" in err["Message"]
                    and attempt < 9):
                raise
            time.sleep(min(2.0 * 1.5 ** attempt, 15.0))
    ctx.on_cleanup(_drop(lambda: cb.delete_project(name=project), "ResourceNotFoundException"))

    got = _refusal(lambda: cb.start_build(projectName=project,
                                          computeTypeOverride=_UNKNOWN_OVERRIDE))
    assert got == ("InvalidInputException", "Invalid compute type provided"), (
        f"StartBuild with computeTypeOverride {_UNKNOWN_OVERRIDE!r} answered {got!r}")
    listed = _builds(cb, project)
    assert listed == [], f"the refused StartBuild left builds {listed!r}"

    build_id = cb.start_build(projectName=project,
                              computeTypeOverride=_LEGAL_OVERRIDE)["build"]["id"]
    ctx.on_cleanup(lambda: _settle(cb, build_id))
    assert re.fullmatch(rf"{re.escape(project)}:[0-9a-f-]{{36}}", build_id), (
        f"build id has an unexpected form: {build_id!r}")
    done = _finish(cb, build_id)
    assert (done["buildStatus"], done["environment"]["computeType"]) == (
        "SUCCEEDED", _LEGAL_OVERRIDE), (
        f"the overridden build ended {done['buildStatus']!r} on {done['environment']!r}")
    listed = _builds(cb, project)
    assert listed == [build_id], f"the project lists builds {listed!r}, expected only the started one"
    stored = cb.batch_get_projects(names=[project])["projects"][0]["environment"]["computeType"]
    assert stored == _PROJECT_COMPUTE, f"an override changed the project's compute type to {stored!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
