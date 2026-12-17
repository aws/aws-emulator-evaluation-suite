"""build-inherits-defaulted-queued-timeout-unless-overridden."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "build-inherits-defaulted-queued-timeout-unless-overridden"
GROUP = "defaults"
SERVICES = ["codebuild"]

_IMAGE = "aws/codebuild/amazonlinux-x86_64-standard:5.0"
_BUILDSPEC = "version: 0.2\nphases:\n  build:\n    commands:\n      - echo timeouts\n"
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
    """A project created without queuedTimeoutInMinutes gets 480, every build it runs carries 480
    unless StartBuild overrides it, and an override applies to that build alone.
    """
    iam = ctx.client("iam")
    cb = ctx.client("codebuild")

    role = ctx.unique_name("sim2real-cbqto-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        "CreateRole returned an ARN not of the form arn:<partition>:iam::<account>:role/<name>"
    )

    project = ctx.unique_name("sim2real-cbqto-")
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

    stored = cb.batch_get_projects(names=[project])["projects"][0]
    assert stored["queuedTimeoutInMinutes"] == 480, (
        f"project queuedTimeoutInMinutes={stored.get('queuedTimeoutInMinutes')!r}, expected 480"
    )

    inherited = cb.start_build(projectName=project)["build"]["id"]
    ctx.on_cleanup(lambda bid=inherited: _stop_and_settle(cb, bid))
    overridden = cb.start_build(projectName=project, queuedTimeoutInMinutesOverride=5)["build"][
        "id"
    ]
    ctx.on_cleanup(lambda bid=overridden: _stop_and_settle(cb, bid))
    for bid in (inherited, overridden):
        assert re.fullmatch(rf"{re.escape(project)}:[0-9a-f-]{{36}}", bid), (
            "StartBuild returned a build id not of the form <project>:<uuid>"
        )
    assert inherited != overridden, "two StartBuild calls returned the same build id"

    done = _builds_done(cb, [inherited, overridden], min(600.0, (ctx.time_left() or 900.0) - 120))
    statuses = {done[inherited]["buildStatus"], done[overridden]["buildStatus"]}
    assert statuses == {"SUCCEEDED"}, (
        f"build statuses were {done[inherited]['buildStatus']!r} and "
        f"{done[overridden]['buildStatus']!r}, expected both SUCCEEDED"
    )
    assert done[inherited]["queuedTimeoutInMinutes"] == 480, (
        f"build without an override carries queuedTimeoutInMinutes="
        f"{done[inherited].get('queuedTimeoutInMinutes')!r}, expected the project's 480"
    )
    assert done[overridden]["queuedTimeoutInMinutes"] == 5, (
        f"build with queuedTimeoutInMinutesOverride=5 carries "
        f"{done[overridden].get('queuedTimeoutInMinutes')!r}, expected 5"
    )

    after = cb.batch_get_projects(names=[project])["projects"][0]
    assert after["queuedTimeoutInMinutes"] == 480, (
        f"after an overriding build the project reads "
        f"queuedTimeoutInMinutes={after.get('queuedTimeoutInMinutes')!r}, expected 480"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
