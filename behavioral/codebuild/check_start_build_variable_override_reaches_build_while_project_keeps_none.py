"""start-build-variable-override-reaches-build-while-project-keeps-none."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-build-variable-override-reaches-build-while-project-keeps-none"
GROUP = "environment"
SERVICES = ["codebuild"]

_IMAGE = "aws/codebuild/amazonlinux-x86_64-standard:5.0"
_BUILDSPEC = """version: 0.2
env:
  exported-variables:
    - SEEN
phases:
  build:
    commands:
      - if test -z "$GREETING"; then export SEEN=none; else export SEEN="got:$GREETING"; fi
"""
_TERMINAL = {"SUCCEEDED", "FAILED", "FAULT", "STOPPED", "TIMED_OUT"}
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "codebuild.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _create_with_role_retry(cb, args: dict) -> dict:
    """CreateProject, retried while a new role is not yet assumable by CodeBuild."""
    for attempt in range(10):
        try:
            return cb.create_project(**args)["project"]
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidInputException" or "sts:AssumeRole" not in err["Message"]:
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 * 2**attempt, 15))
    raise AssertionError("unreachable")


def _builds_done(cb, ids: list[str], budget_s: float) -> dict[str, dict]:
    """Poll BatchGetBuilds until every build in ``ids`` is in a terminal status."""
    deadline = time.monotonic() + budget_s
    while True:
        got = {b["id"]: b for b in cb.batch_get_builds(ids=ids)["builds"]}
        if len(got) == len(ids) and all(b["buildStatus"] in _TERMINAL for b in got.values()):
            return got
        if time.monotonic() > deadline:
            states = {i: got.get(i, {}).get("buildStatus") for i in ids}
            raise AssertionError(f"builds not terminal within {budget_s:.0f}s: {states!r}")
        time.sleep(2)


def _stop_and_settle(cb, build_id: str) -> None:
    """Stop a build that is still running, then wait until it is terminal."""
    builds = cb.batch_get_builds(ids=[build_id])["builds"]
    if builds and builds[0]["buildStatus"] not in _TERMINAL:
        cb.stop_build(id=build_id)
    _builds_done(cb, [build_id], 300)


def _exported(build: dict) -> dict[str, str]:
    return {v["name"]: v.get("value") for v in build.get("exportedEnvironmentVariables", [])}


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "concern:representation",
    "dp:api",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """A project created without environmentVariables stores an empty list, its builds see no
    variable, and a StartBuild override reaches only that build's shell and leaves the project empty.
    """
    iam = ctx.client("iam")
    cb = ctx.client("codebuild")

    role = ctx.unique_name("sim2real-cbenv-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        "CreateRole returned an ARN not of the form arn:<partition>:iam::<account>:role/<name>"
    )

    project = ctx.unique_name("sim2real-cbenv-")
    _create_with_role_retry(
        cb,
        {
            "name": project,
            "source": {"type": "NO_SOURCE", "buildspec": _BUILDSPEC},
            "artifacts": {"type": "NO_ARTIFACTS"},
            "environment": {
                "type": "LINUX_CONTAINER",
                "image": _IMAGE,
                "computeType": "BUILD_GENERAL1_SMALL",
            },
            "serviceRole": role_arn,
            "logsConfig": {"cloudWatchLogs": {"status": "DISABLED"}},
            "tags": [{"key": "sim2real", "value": CHECK}],
        },
    )
    ctx.on_cleanup(
        _teardown(lambda: cb.delete_project(name=project), "ResourceNotFoundException")
    )

    stored = cb.batch_get_projects(names=[project])["projects"][0]["environment"]
    assert stored["environmentVariables"] == [], (
        f"project environmentVariables={stored.get('environmentVariables')!r}, expected []"
    )

    plain = cb.start_build(projectName=project)["build"]["id"]
    ctx.on_cleanup(lambda bid=plain: _stop_and_settle(cb, bid))
    override = [{"name": "GREETING", "value": "hello-override", "type": "PLAINTEXT"}]
    greeted = cb.start_build(projectName=project, environmentVariablesOverride=override)["build"][
        "id"
    ]
    ctx.on_cleanup(lambda bid=greeted: _stop_and_settle(cb, bid))
    for bid in (plain, greeted):
        assert re.fullmatch(rf"{re.escape(project)}:[0-9a-f-]{{36}}", bid), (
            "StartBuild returned a build id not of the form <project>:<uuid>"
        )
    assert plain != greeted, "two StartBuild calls returned the same build id"

    done = _builds_done(cb, [plain, greeted], min(600.0, (ctx.time_left() or 900.0) - 120))
    assert (done[plain]["buildStatus"], done[greeted]["buildStatus"]) == ("SUCCEEDED", "SUCCEEDED"), (
        f"build statuses were {done[plain]['buildStatus']!r} and "
        f"{done[greeted]['buildStatus']!r}, expected both SUCCEEDED"
    )
    assert done[plain]["environment"]["environmentVariables"] == [], (
        f"build without an override lists "
        f"{done[plain]['environment'].get('environmentVariables')!r}, expected []"
    )
    assert _exported(done[plain]) == {"SEEN": "none"}, (
        f"build without an override exported {_exported(done[plain])!r}, expected SEEN=none"
    )
    assert done[greeted]["environment"]["environmentVariables"] == override, (
        f"overriding build lists {done[greeted]['environment'].get('environmentVariables')!r}, "
        f"expected {override!r}"
    )
    assert _exported(done[greeted]) == {"SEEN": "got:hello-override"}, (
        f"overriding build exported {_exported(done[greeted])!r}, expected SEEN=got:hello-override"
    )

    after = cb.batch_get_projects(names=[project])["projects"][0]["environment"]
    assert after["environmentVariables"] == [], (
        f"after an overriding build the project lists {after.get('environmentVariables')!r}, "
        "expected []"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
