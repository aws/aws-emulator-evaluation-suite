"""start-build-unknown-cache-override-type-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-build-unknown-cache-override-type-rejected"
GROUP = "build-overrides"
SERVICES = ["codebuild", "iam"]

_IMAGE = "aws/codebuild/amazonlinux2-x86_64-standard:5.0"
_BUILDSPEC = "version: 0.2\nphases:\n  build:\n    commands:\n      - mkdir -p scratch\n      - test -d scratch\n"
_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})
_PROJECT_CACHE = {"type": "LOCAL", "modes": ["LOCAL_CUSTOM_CACHE"]}
_UNKNOWN_TYPE = "NOCACHE"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, quoting what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _build_ids(cb, project: str) -> list[str]:
    ids: list[str] = []
    for page in cb.get_paginator("list_builds_for_project").paginate(projectName=project):
        ids.extend(page["ids"])
    return ids


def _create_project(cb, name: str, role_arn: str) -> None:
    """Create the project, retrying only while the new role is not yet assumable by CodeBuild."""
    for attempt in range(8):
        try:
            cb.create_project(
                name=name,
                source={"type": "NO_SOURCE", "buildspec": _BUILDSPEC},
                artifacts={"type": "NO_ARTIFACTS"},
                cache=_PROJECT_CACHE,
                environment={"type": "LINUX_CONTAINER", "image": _IMAGE,
                             "computeType": "BUILD_GENERAL1_SMALL"},
                serviceRole=role_arn,
                logsConfig={"cloudWatchLogs": {"status": "DISABLED"},
                            "s3Logs": {"status": "DISABLED"}},
                tags=[{"key": "sim2real", "value": CHECK}],
            )
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidInputException" or "sts:AssumeRole" not in err.get("Message", ""):
                raise
            if attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 16))


def _wait_complete(cb, build_id: str, ctx) -> dict:
    left = ctx.time_left()
    cap = 600.0 if left is None else max(5.0, min(600.0, left - 60.0))
    deadline = time.monotonic() + cap
    while True:
        build = cb.batch_get_builds(ids=[build_id])["builds"][0]
        if build["buildComplete"]:
            return build
        if time.monotonic() > deadline:
            raise AssertionError(f"build still {build['buildStatus']!r} after {cap:.0f}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """StartBuild refuses a cacheOverride type outside NO_CACHE, S3 and LOCAL with InvalidInputException
    and starts no build; a NO_CACHE override runs one build without a cache while the project keeps
    the LOCAL cache it was created with.

    Reference: https://docs.aws.amazon.com/codebuild/latest/APIReference/API_StartBuild.html
    """
    cb = ctx.client("codebuild")
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-behav-cbcache-")
    project = ctx.unique_name("sim2real-behav-cbcache-")

    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        f"CreateRole returned ARN {role_arn!r} for role {role!r}"
    )

    _create_project(cb, project, role_arn)
    ctx.on_cleanup(_teardown(lambda: cb.delete_project(name=project), "ResourceNotFoundException"))

    code, message = _refusal(
        lambda: cb.start_build(projectName=project, cacheOverride={"type": _UNKNOWN_TYPE})
    )
    assert (code, message) == ("InvalidInputException", "Invalid cache: unknown cache type"), (
        f"an unknown cacheOverride type was refused with {code!r} / {message!r}"
    )
    assert _build_ids(cb, project) == [], "the refused StartBuild left a build on the project"

    started = cb.start_build(projectName=project, cacheOverride={"type": "NO_CACHE"})["build"]
    build_id = started["id"]

    def _finish_and_delete(bid=build_id) -> None:
        _wait_complete(cb, bid, ctx)
        cb.batch_delete_builds(ids=[bid])

    ctx.on_cleanup(_finish_and_delete)
    assert re.fullmatch(
        rf"{re.escape(project)}:[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}",
        build_id,
    ), f"build id {build_id!r} is not the project name followed by a build UUID"

    done = _wait_complete(cb, build_id, ctx)
    assert done["buildStatus"] == "SUCCEEDED", f"the overridden build ended {done['buildStatus']!r}"
    assert done["cache"] == {"type": "NO_CACHE"}, f"the build ran with cache {done['cache']!r}"

    kept = cb.batch_get_projects(names=[project])["projects"][0]["cache"]
    assert kept.get("type") == "LOCAL" and kept.get("modes") == ["LOCAL_CUSTOM_CACHE"], (
        f"the project's cache became {kept!r} after a per-build override"
    )
    assert _build_ids(cb, project) == [build_id], (
        f"the project lists {_build_ids(cb, project)!r}, expected only the accepted build"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
