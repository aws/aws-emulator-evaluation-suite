"""project-with-optional-members-omitted-reads-back-defaults-and-its-build-inherits-them."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "project-with-optional-members-omitted-reads-back-defaults-and-its-build-inherits-them"
GROUP = "project-defaults"
SERVICES = ["codebuild"]

_IMAGE = "aws/codebuild/standard:7.0"
_ABSENT = "<member absent>"
_SPEC = "version: 0.2\nphases:\n  build:\n    commands:\n      - echo minimal-project-ran\n"


def _quiet(undo, *codes):
    """A cleanup that tolerates only the given not-found codes."""

    def go():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return go


def _budget_s(ctx, cap):
    left = ctx.time_left()
    return cap if left is None else max(30.0, min(cap, left - 60))


def _create_minimal(cb, args):
    """CreateProject, retried with backoff only while the fresh role's trust is not yet visible."""
    pause = 2.0
    for attempt in range(10):
        try:
            return cb.create_project(**args)["project"]
        except ClientError as exc:
            err = exc.response["Error"]
            if attempt == 9 or err["Code"] != "InvalidInputException" or "sts:AssumeRole" not in err.get("Message", ""):
                raise
            time.sleep(pause)
            pause = min(pause * 2, 10.0)
    raise AssertionError("unreachable")


def _wait_done(cb, ctx, build_id):
    pause = 2.0
    stop_at = time.monotonic() + _budget_s(ctx, 600.0)
    while True:
        build = cb.batch_get_builds(ids=[build_id])["builds"][0]
        if build["buildStatus"] != "IN_PROGRESS":
            return build
        if time.monotonic() > stop_at:
            raise AssertionError(f"build still {build['buildStatus']!r} at phase {build.get('currentPhase')!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 8.0)


def _halt(cb, ctx, build_id):
    def go():
        try:
            cb.stop_build(id=build_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInputException":
                raise
        _wait_done(cb, ctx, build_id)

    return go


def _shape(project):
    """The graded members of a project created without its optional members."""
    return {
        "description": project.get("description"),
        "timeoutInMinutes": project.get("timeoutInMinutes"),
        "queuedTimeoutInMinutes": project.get("queuedTimeoutInMinutes"),
        "encryptionKey": project.get("encryptionKey"),
        "tags": project["tags"] if "tags" in project else _ABSENT,
        "artifacts": project.get("artifacts"),
        "environmentVariables": project["environment"].get("environmentVariables"),
        "privilegedMode": project["environment"].get("privilegedMode"),
        "imagePullCredentialsType": project["environment"].get("imagePullCredentialsType"),
        "sourceType": project["source"]["type"],
        "sourceAuth": project["source"].get("auth"),
        "cacheType": project.get("cache", {}).get("type"),
        "logsConfigPresent": "logsConfig" in project,
        "badgeEnabled": project.get("badge", {}).get("badgeEnabled"),
    }


@tags("axis:happy-path", "cap:c3", "concern:representation", "concern:data-plane",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A NO_SOURCE project given only its required members and a buildspec reads back the
    defaults (60-minute timeout, 480-minute queue timeout, the S3 managed key, no cache, badge
    off, no logsConfig, no tags), and a build of it inherits them and runs.

    Reference: https://docs.aws.amazon.com/codebuild/latest/APIReference/API_CreateProject.html
    """
    cb = ctx.client("codebuild")
    iam = ctx.client("iam")

    role = ctx.unique_name("sim2real-cbmin-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": "codebuild-minimal-project"}])["Role"]["Arn"]
    ctx.on_cleanup(_quiet(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    name = ctx.unique_name("sim2real-cbmin-")
    created = _create_minimal(cb, {
        "name": name,
        "source": {"type": "NO_SOURCE", "buildspec": _SPEC},
        "artifacts": {"type": "NO_ARTIFACTS"},
        "environment": {"type": "LINUX_CONTAINER", "image": _IMAGE,
                        "computeType": "BUILD_GENERAL1_SMALL"},
        "serviceRole": role_arn,
    })
    ctx.on_cleanup(_quiet(lambda: cb.delete_project(name=name), "ResourceNotFoundException"))

    expected = {
        "description": None,
        "timeoutInMinutes": 60,
        "queuedTimeoutInMinutes": 480,
        "encryptionKey": f"arn:aws:kms:{ctx.region}:{ctx.account}:alias/aws/s3",
        "tags": _ABSENT,
        "artifacts": {"type": "NO_ARTIFACTS"},
        "environmentVariables": [],
        "privilegedMode": False,
        "imagePullCredentialsType": "CODEBUILD",
        "sourceType": "NO_SOURCE",
        "sourceAuth": None,
        "cacheType": "NO_CACHE",
        "logsConfigPresent": False,
        "badgeEnabled": False,
    }
    # CreateProject omits the tags and logsConfig members; BatchGetProjects returns tags as [].
    assert _shape(created) == expected, f"CreateProject answered {_shape(created)!r}, expected {expected!r}"

    read = cb.batch_get_projects(names=[name])
    assert read["projectsNotFound"] == [], f"BatchGetProjects could not find the project: {read['projectsNotFound']!r}"
    expected_read = {**expected, "tags": []}
    assert _shape(read["projects"][0]) == expected_read, (
        f"BatchGetProjects reads {_shape(read['projects'][0])!r}, expected {expected_read!r}")

    build_id = cb.start_build(projectName=name, logsConfigOverride={
        "cloudWatchLogs": {"status": "DISABLED"}, "s3Logs": {"status": "DISABLED"}})["build"]["id"]
    ctx.on_cleanup(_halt(cb, ctx, build_id))
    build = _wait_done(cb, ctx, build_id)
    assert build["buildStatus"] == "SUCCEEDED", f"the build ended {build['buildStatus']!r}, expected SUCCEEDED"
    inherited = {k: build.get(k) for k in ("timeoutInMinutes", "queuedTimeoutInMinutes", "encryptionKey")}
    want = {k: expected[k] for k in inherited}
    assert inherited == want, f"the build ran with {inherited!r}, expected the project defaults {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
