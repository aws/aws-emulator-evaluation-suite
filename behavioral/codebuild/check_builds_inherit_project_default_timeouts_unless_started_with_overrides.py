"""builds-inherit-project-default-timeouts-unless-started-with-overrides."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "builds-inherit-project-default-timeouts-unless-started-with-overrides"
GROUP = "build-timeouts"
SERVICES = ["codebuild"]

_IMAGE = "aws/codebuild/amazonlinux-x86_64-standard:5.0"
_BUILDSPEC = "version: 0.2\nphases:\n  build:\n    commands:\n      - echo timeouts\n"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _assumable_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-cb-tmo-role-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _create_project(cb, **request) -> dict:
    """CreateProject, waiting out a fresh role that CodeBuild cannot assume yet."""
    for attempt in range(10):
        try:
            return cb.create_project(**request)["project"]
        except ClientError as exc:
            msg = exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] != "InvalidInputException" or "role" not in msg.lower():
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _stop_if_running(cb, build_id: str) -> None:
    if cb.batch_get_builds(ids=[build_id])["builds"][0]["buildStatus"] == "IN_PROGRESS":
        cb.stop_build(id=build_id)
    deadline = time.monotonic() + 120
    while cb.batch_get_builds(ids=[build_id])["builds"][0]["buildStatus"] == "IN_PROGRESS":
        if time.monotonic() > deadline:
            raise AssertionError("build still IN_PROGRESS 120 s after StopBuild")
        time.sleep(2)


def _finish(cb, build_ids: list[str], budget_s: float = 900) -> dict[str, dict]:
    deadline = time.monotonic() + budget_s
    while True:
        builds = {b["id"]: b for b in cb.batch_get_builds(ids=build_ids)["builds"]}
        if all(b["buildStatus"] != "IN_PROGRESS" for b in builds.values()):
            return builds
        if time.monotonic() > deadline:
            raise AssertionError(
                f"builds not terminal in {budget_s:.0f} s: "
                f"{sorted(b['buildStatus'] for b in builds.values())!r}")
        time.sleep(2)


def _timeouts(record: dict) -> tuple:
    return record.get("timeoutInMinutes"), record.get("queuedTimeoutInMinutes")


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A build of a project created without timeouts runs with the 60 and 480 minute defaults;
    a build started with overrides carries them alone, and a later project timeout reaches new builds.

    Reference: https://docs.aws.amazon.com/codebuild/latest/APIReference/API_CreateProject.html
    Reference: https://docs.aws.amazon.com/codebuild/latest/APIReference/API_StartBuild.html"""
    cb = ctx.client("codebuild")
    iam = ctx.client("iam")

    role_arn = _assumable_role(ctx, iam)
    project = ctx.unique_name("sim2real-cb-tmo-")[:150]
    created = _create_project(
        cb, name=project, source={"type": "NO_SOURCE", "buildspec": _BUILDSPEC},
        artifacts={"type": "NO_ARTIFACTS"}, serviceRole=role_arn,
        environment={"type": "LINUX_CONTAINER", "computeType": "BUILD_GENERAL1_SMALL",
                     "image": _IMAGE, "privilegedMode": False},
        logsConfig={"cloudWatchLogs": {"status": "DISABLED"}},
        tags=[{"key": "sim2real", "value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: cb.delete_project(name=project),
                             "ResourceNotFoundException"))
    assert _timeouts(created) == (60, 480), (
        f"a project created without timeouts holds {_timeouts(created)!r}, expected (60, 480)")

    plain = cb.start_build(projectName=project)["build"]["id"]
    ctx.on_cleanup(lambda: _stop_if_running(cb, plain))
    custom = cb.start_build(projectName=project, timeoutInMinutesOverride=7,
                            queuedTimeoutInMinutesOverride=9)["build"]["id"]
    ctx.on_cleanup(lambda: _stop_if_running(cb, custom))
    first = _finish(cb, [plain, custom])

    for build_id, want in ((plain, (60, 480)), (custom, (7, 9))):
        build = first[build_id]
        assert build["buildStatus"] == "SUCCEEDED", f"build ended {build['buildStatus']!r}"
        assert _timeouts(build) == want, (
            f"a build expected to run with timeouts {want!r} reports {_timeouts(build)!r}")

    held = cb.batch_get_projects(names=[project])["projects"][0]
    assert _timeouts(held) == (60, 480), (
        f"the overriding build changed the project's timeouts to {_timeouts(held)!r}")

    cb.update_project(name=project, timeoutInMinutes=25)
    after = cb.start_build(projectName=project)["build"]["id"]
    ctx.on_cleanup(lambda: _stop_if_running(cb, after))
    final = _finish(cb, [after, plain])
    assert final[after]["buildStatus"] == "SUCCEEDED", (
        f"the build after the update ended {final[after]['buildStatus']!r}")
    assert _timeouts(final[after]) == (25, 480), (
        f"a build after timeoutInMinutes=25 reports {_timeouts(final[after])!r}, expected (25, 480)")
    assert _timeouts(final[plain]) == (60, 480), (
        f"the update rewrote an earlier build's timeouts to {_timeouts(final[plain])!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
