"""buildspec-version-0-1-runs-each-command-in-its-own-shell."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "buildspec-version-0-1-runs-each-command-in-its-own-shell"
GROUP = "build-environment"
SERVICES = ["codebuild"]

_DONE = {"SUCCEEDED", "FAILED", "FAULT", "STOPPED", "TIMED_OUT"}


def _spec(version: str, carried: str, moved: str) -> str:
    """One build phase that sets a variable and a directory, then tests both in later commands."""
    return (
        f"version: {version}\n"
        "phases:\n"
        "  build:\n"
        "    commands:\n"
        "      - export CARRIED_MARK=present\n"
        f"      - {carried}\n"
        "      - cd /tmp\n"
        f"      - {moved}\n"
    )


SHARED = _spec("0.2", 'test "${CARRIED_MARK:-}" = present', 'test "$(pwd)" = /tmp')
ISOLATED = _spec("0.1", 'test -z "${CARRIED_MARK:-}"', 'test "$(pwd)" != /tmp')


def _limit(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 60.0))


def _quiet_if_gone(undo, *codes: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in codes:
                return
            raise
    return run_undo


def _build_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-cbshell-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_quiet_if_gone(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _new_project(ctx, cb, role_arn: str) -> str:
    """A NO_SOURCE project on the 0.2 buildspec; creation waits until the new role is assumable."""
    name = ctx.unique_name("sim2real-cbshell-")
    for attempt in range(10):
        try:
            cb.create_project(
                name=name,
                source={"type": "NO_SOURCE", "buildspec": SHARED},
                artifacts={"type": "NO_ARTIFACTS"},
                environment={"type": "LINUX_CONTAINER", "computeType": "BUILD_GENERAL1_SMALL",
                             "image": "aws/codebuild/amazonlinux-x86_64-standard:5.0",
                             "privilegedMode": False},
                serviceRole=role_arn,
                timeoutInMinutes=10,
                logsConfig={"cloudWatchLogs": {"status": "DISABLED"},
                            "s3Logs": {"status": "DISABLED"}},
                tags=[{"key": "sim2real", "value": CHECK}],
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidInputException" or "sts:AssumeRole" not in err["Message"]:
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_quiet_if_gone(lambda n=name: cb.delete_project(name=n),
                                  "ResourceNotFoundException"))
    return name


def _settled(ctx, cb, build_id: str, wanted: float = 600.0) -> dict:
    deadline = time.monotonic() + _limit(ctx, wanted)
    while True:
        got = cb.batch_get_builds(ids=[build_id])["builds"]
        assert len(got) == 1, f"BatchGetBuilds returned {len(got)} builds for one id"
        if got[0]["buildStatus"] in _DONE and got[0].get("buildComplete"):
            return got[0]
        if time.monotonic() > deadline:
            raise AssertionError(f"build still {got[0]['buildStatus']!r} at the deadline")
        time.sleep(2)


def _drop_build(ctx, cb, build_id: str):
    def run_undo() -> None:
        try:
            cb.stop_build(id=build_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("InvalidInputException",
                                                     "ResourceNotFoundException"):
                raise
        _settled(ctx, cb, build_id, 300.0)
        res = cb.batch_delete_builds(ids=[build_id])
        assert not res.get("buildsNotDeleted"), f"build not deleted: {res['buildsNotDeleted']!r}"
    return run_undo


def _id_shape(project: str, build_id: str) -> None:
    """A build id is the project name and a UUID joined by a colon."""
    assert re.fullmatch(rf"{re.escape(project)}:[0-9a-f]{{8}}(-[0-9a-f]{{4}}){{3}}-[0-9a-f]{{12}}", build_id), (
        f"build id of length {len(build_id)} is not <project>:<uuid>"
    )


def _phase(build: dict, name: str) -> str | None:
    return next((p.get("phaseStatus") for p in build.get("phases", []) if p["phaseType"] == name), None)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """Buildspec 0.2 runs a phase's commands in one shell, so an export and a cd reach later
    commands; under 0.1 each command gets its own shell and neither carries over.

    Reference: https://docs.aws.amazon.com/codebuild/latest/userguide/build-env-ref-cmd.html
    Reference: https://docs.aws.amazon.com/codebuild/latest/userguide/build-spec-ref.html
    """
    cb = ctx.client("codebuild")
    iam = ctx.client("iam")
    project = _new_project(ctx, cb, _build_role(ctx, iam))

    shared = cb.start_build(projectName=project)["build"]["id"]
    ctx.on_cleanup(_drop_build(ctx, cb, shared))
    _id_shape(project, shared)
    isolated = cb.start_build(projectName=project, buildspecOverride=ISOLATED)["build"]["id"]
    ctx.on_cleanup(_drop_build(ctx, cb, isolated))
    _id_shape(project, isolated)
    assert shared != isolated, "two StartBuild calls returned one build id"

    for build_id, label in ((shared, "0.2"), (isolated, "0.1")):
        build = _settled(ctx, cb, build_id)
        status, phase = build["buildStatus"], _phase(build, "BUILD")
        assert (status, phase) == ("SUCCEEDED", "SUCCEEDED"), (
            f"the version {label} build ended {status!r} with its BUILD phase {phase!r}"
        )
        spec = build["source"].get("buildspec")
        expected = SHARED if label == "0.2" else ISOLATED
        assert spec == expected, f"the version {label} build ran buildspec {spec!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
