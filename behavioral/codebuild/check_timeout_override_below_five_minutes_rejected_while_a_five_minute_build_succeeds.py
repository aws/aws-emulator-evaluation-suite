"""timeout-override-below-five-minutes-rejected-while-a-five-minute-build-succeeds."""
from __future__ import annotations

import json
import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "timeout-override-below-five-minutes-rejected-while-a-five-minute-build-succeeds"
GROUP = "build-timeouts"
SERVICES = ["codebuild"]

_IMAGE = "aws/codebuild/amazonlinux-x86_64-standard:5.0"
_TAG = [{"key": "sim2real", "value": "codebuild-timeout-floor"}]
_SPEC = "version: 0.2\nphases:\n  build:\n    commands:\n      - exit 0\n"
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_PHASE_ORDER = [
    "SUBMITTED", "QUEUED", "PROVISIONING", "DOWNLOAD_SOURCE", "INSTALL", "PRE_BUILD",
    "BUILD", "POST_BUILD", "UPLOAD_ARTIFACTS", "FINALIZING", "COMPLETED",
]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused, but it returned {result!r}")


def _service_role(ctx, iam) -> str:
    """A role CodeBuild may assume; a build with no source, logs or artifacts needs no permission."""
    name = ctx.unique_name("sim2real-cbto-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": "codebuild-timeout-floor"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _make_project(ctx, cb, name: str, role_arn: str) -> None:
    """CreateProject, retried while the new role's trust is still propagating to CodeBuild."""
    args = dict(
        name=name,
        source={"type": "NO_SOURCE", "buildspec": _SPEC},
        artifacts={"type": "NO_ARTIFACTS"},
        environment={"type": "LINUX_CONTAINER", "image": _IMAGE,
                     "computeType": "BUILD_GENERAL1_SMALL", "privilegedMode": False},
        serviceRole=role_arn,
        timeoutInMinutes=60,
        logsConfig={"cloudWatchLogs": {"status": "DISABLED"}, "s3Logs": {"status": "DISABLED"}},
        tags=_TAG,
    )
    for attempt in range(10):
        try:
            cb.create_project(**args)
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidInputException" or "not authorized" not in err.get("Message", "") \
                    or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))
    ctx.on_cleanup(_teardown(lambda: cb.delete_project(name=name), "ResourceNotFoundException"))


def _stop(cb, build_id: str) -> None:
    status = cb.batch_get_builds(ids=[build_id])["builds"]
    if status and not status[0]["buildComplete"]:
        cb.stop_build(id=build_id)


def _until_complete(ctx, cb, build_id: str) -> dict:
    """The build once it reports buildComplete; the wait is bounded by the check's own budget."""
    left = ctx.time_left()
    deadline = time.monotonic() + (max(30.0, left - 60.0) if left is not None else 600.0)
    while True:
        build = cb.batch_get_builds(ids=[build_id])["builds"][0]
        if build["buildComplete"]:
            return build
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the build never completed; it is {build['buildStatus']!r} in {build['currentPhase']!r}"
            )
        time.sleep(2)


def _project_builds(cb, name: str) -> list[str]:
    ids, token = [], None
    while True:
        page = cb.list_builds_for_project(projectName=name, **({"nextToken": token} if token else {}))
        ids.extend(page.get("ids", []))
        token = page.get("nextToken")
        if not token:
            return ids


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """StartBuild refuses timeout overrides of 0 and 4 minutes, below the 5-minute floor, and starts nothing,
    while the same build at the 5-minute floor runs `exit 0` through every phase to SUCCEEDED.

    Reference: https://docs.aws.amazon.com/codebuild/latest/APIReference/API_StartBuild.html
    """
    cb = ctx.client("codebuild")
    # The SDK enforces the model's minimum locally; the refusal under test is the service's own.
    unchecked = ctx.client("codebuild", config=Config(parameter_validation=False))
    iam = ctx.client("iam")

    role_arn = _service_role(ctx, iam)
    project = ctx.unique_name("sim2real-cbto-proj-")
    _make_project(ctx, cb, project, role_arn)

    started = cb.start_build(projectName=project, timeoutInMinutesOverride=5)["build"]
    build_id = started["id"]
    ctx.on_cleanup(_teardown(lambda: _stop(cb, build_id), "ResourceNotFoundException"))
    assert re.fullmatch(re.escape(project) + ":" + _UUID, build_id), (
        f"build id {build_id!r} is not <project>:<uuid> for project {project!r}"
    )

    for below in (0, 4):
        got = _refusal(lambda m=below: unchecked.start_build(projectName=project, timeoutInMinutesOverride=m))
        assert got == (
            "InvalidInputException", "Invalid timeout. Should be between 5 minutes and 36 hours",
        ), f"a {below}-minute timeout override was answered {got!r}"

    build = _until_complete(ctx, cb, build_id)
    phases = build.get("phases", [])
    summary = [(p.get("phaseType"), p.get("phaseStatus"), p.get("durationInSeconds")) for p in phases]
    assert build["buildStatus"] == "SUCCEEDED", f"an `exit 0` build ended {build['buildStatus']!r}: {summary!r}"
    assert build["currentPhase"] == "COMPLETED", f"the finished build sits in {build['currentPhase']!r}"
    assert build["timeoutInMinutes"] == 5, f"the build kept timeoutInMinutes {build['timeoutInMinutes']!r}, not 5"
    assert [p.get("phaseType") for p in phases] == _PHASE_ORDER, f"the phases ran as {summary!r}"
    for phase in phases[:-1]:
        assert phase.get("phaseStatus") == "SUCCEEDED", f"phase {phase.get('phaseType')!r} ended {summary!r}"
        assert type(phase.get("durationInSeconds")) is int and phase["durationInSeconds"] >= 0, (
            f"phase {phase.get('phaseType')!r} reports durationInSeconds {phase.get('durationInSeconds')!r}"
        )
    assert "phaseStatus" not in phases[-1] and "endTime" not in phases[-1], (
        f"the COMPLETED phase is a terminal marker, yet reports {phases[-1]!r}"
    )

    listed = _project_builds(cb, project)
    assert listed == [build_id], (
        f"the project must hold only the build at the floor; ListBuildsForProject shows {len(listed)} "
        f"build(s), the started one {'present' if build_id in listed else 'absent'}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
