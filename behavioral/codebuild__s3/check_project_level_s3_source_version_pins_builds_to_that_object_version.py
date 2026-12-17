"""project-level-s3-source-version-pins-builds-to-that-object-version."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "project-level-s3-source-version-pins-builds-to-that-object-version"
GROUP = "source-versions"
SERVICES = ["codebuild", "s3"]

_IMAGE = "aws/codebuild/amazonlinux-x86_64-standard:5.0"
_TERMINAL = {"SUCCEEDED", "FAILED", "FAULT", "TIMED_OUT", "STOPPED"}
_SPEC = "\n".join([
    "version: 0.2",
    "env:",
    "  exported-variables:",
    "    - READ_TOKEN",
    "phases:",
    "  build:",
    "    commands:",
    '      - export READ_TOKEN="$(cat input/token.txt)"',
    '      - test -n "$READ_TOKEN"',
])


def _gone_ok(undo, *missing: str):
    """Wrap ``undo`` so only the resource's own not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return call


def _archive(token: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("input/token.txt", token)
    return buf.getvalue()


def _empty_and_drop_bucket(s3, bucket: str) -> None:
    """Remove every object version and delete marker, then the versioned bucket."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                      for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
            if doomed:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _wait_cap(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(30.0, min(wanted, left - 90.0))


def _settle_builds(ctx, cb, ids: list[str]) -> dict[str, dict]:
    """Each build once it reports buildComplete; raises naming the stragglers at the deadline."""
    cap = _wait_cap(ctx, 720.0)
    deadline = time.monotonic() + cap
    while True:
        found = {b["id"]: b for b in cb.batch_get_builds(ids=ids)["builds"]}
        pending = [i for i in ids if not found.get(i, {}).get("buildComplete")]
        if not pending:
            return found
        if time.monotonic() > deadline:
            raise AssertionError(
                f"{len(pending)} build(s) still running after {cap:.0f}s: "
                f"{[(found.get(i, {}).get('buildStatus'), found.get(i, {}).get('currentPhase')) for i in pending]!r}"
            )
        time.sleep(2)


def _halt_build(cb, build_id: str) -> None:
    """Stop a build that is still running and wait until it is terminal."""
    status = cb.batch_get_builds(ids=[build_id])["builds"][0]["buildStatus"]
    if status not in _TERMINAL:
        cb.stop_build(id=build_id)
    for _ in range(45):
        if cb.batch_get_builds(ids=[build_id])["builds"][0]["buildStatus"] in _TERMINAL:
            return
        time.sleep(2)
    raise AssertionError("a build did not reach a terminal status during cleanup")


def _exports(build: dict) -> dict:
    return {v["name"]: v.get("value") for v in build.get("exportedEnvironmentVariables") or []}


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A project whose S3 sourceVersion names an older object version builds that version's bytes,
    not the latest, until a build-level sourceVersion overrides it.

    Reference: https://docs.aws.amazon.com/codebuild/latest/APIReference/API_CreateProject.html
    Reference: https://docs.aws.amazon.com/codebuild/latest/userguide/sample-source-version.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    cb = ctx.client("codebuild")

    bucket = ctx.unique_name("sim2real-xsvc-cbpin-").lower()
    # us-east-1 is the one Region whose CreateBucket refuses a LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _empty_and_drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket,
                          Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})

    key = "input.zip"
    older_token = ctx.unique_name("older-")
    newer_token = ctx.unique_name("newer-")
    older = s3.put_object(Bucket=bucket, Key=key, Body=_archive(older_token)).get("VersionId")
    newer = s3.put_object(Bucket=bucket, Key=key, Body=_archive(newer_token)).get("VersionId")
    for label, vid in (("first", older), ("second", newer)):
        assert isinstance(vid, str) and vid and vid != "null", (
            f"the {label} upload to a versioned bucket returned VersionId {vid!r}"
        )
    assert older != newer, "two uploads of one key returned the same VersionId"
    head = s3.head_object(Bucket=bucket, Key=key)
    assert head.get("VersionId") == newer, (
        f"the unversioned read of {key} is not the second upload: {head.get('VersionId')!r}"
    )

    role = ctx.unique_name("sim2real-xsvc-cbpin-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="fetch-input", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:GetObjectVersion"],
             "Resource": f"arn:aws:s3:::{bucket}/*"},
            {"Effect": "Allow", "Action": ["s3:GetBucketAcl", "s3:GetBucketLocation"],
             "Resource": f"arn:aws:s3:::{bucket}"},
        ]}))
    ctx.on_cleanup(_gone_ok(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="fetch-input"), "NoSuchEntity"))

    project = ctx.unique_name("sim2real-xsvc-cbpin-")
    for attempt in range(10):
        try:
            cb.create_project(
                name=project,
                source={"type": "S3", "location": f"{bucket}/{key}", "buildspec": _SPEC},
                sourceVersion=older,
                artifacts={"type": "NO_ARTIFACTS"},
                environment={"type": "LINUX_CONTAINER", "image": _IMAGE,
                             "computeType": "BUILD_GENERAL1_SMALL", "privilegedMode": False},
                serviceRole=role_arn,
                timeoutInMinutes=5,
                logsConfig={"cloudWatchLogs": {"status": "DISABLED"},
                            "s3Logs": {"status": "DISABLED"}},
                tags=[{"key": "sim2real", "value": CHECK}],
            )
            break
        except ClientError as exc:
            # A role made a moment ago may not yet be assumable by CodeBuild.
            if exc.response["Error"]["Code"] != "InvalidInputException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_gone_ok(lambda: cb.delete_project(name=project), "ResourceNotFoundException"))

    stored = cb.batch_get_projects(names=[project])["projects"]
    assert [p.get("sourceVersion") for p in stored] == [older], (
        f"BatchGetProjects holds sourceVersion {[p.get('sourceVersion') for p in stored]!r}, "
        f"expected the first upload's version id"
    )

    pinned_id = cb.start_build(projectName=project)["build"]["id"]
    ctx.on_cleanup(lambda bid=pinned_id: _halt_build(cb, bid))
    override_id = cb.start_build(projectName=project, sourceVersion=newer)["build"]["id"]
    ctx.on_cleanup(lambda bid=override_id: _halt_build(cb, bid))
    for bid in (pinned_id, override_id):
        assert re.fullmatch(rf"{re.escape(project)}:[0-9a-f-]{{36}}", bid), (
            f"StartBuild returned id {bid!r}, not <project>:<uuid>"
        )

    done = _settle_builds(ctx, cb, [pinned_id, override_id])
    pinned, override = done[pinned_id], done[override_id]
    for label, build in (("project-pinned", pinned), ("overridden", override)):
        steps = [(p.get("phaseType"), p.get("phaseStatus")) for p in build.get("phases", [])]
        assert build["buildStatus"] == "SUCCEEDED", (
            f"the {label} build ended {build['buildStatus']!r}; phases {steps!r}"
        )

    assert pinned.get("sourceVersion") == older, (
        f"the build started with no override reports sourceVersion "
        f"{pinned.get('sourceVersion')!r}, not the project's pinned version"
    )
    got = _exports(pinned).get("READ_TOKEN")
    assert got == older_token, (
        f"the project-pinned build read token {got!r}; expected the pinned version's "
        f"{older_token!r}, not the latest {newer_token!r}"
    )

    assert override.get("sourceVersion") == newer, (
        f"the build started with sourceVersion set reports {override.get('sourceVersion')!r}, "
        f"not the build-level version"
    )
    got = _exports(override).get("READ_TOKEN")
    assert got == newer_token, (
        f"the build-level sourceVersion build read token {got!r}; expected {newer_token!r}"
    )

    still = cb.batch_get_projects(names=[project])["projects"][0].get("sourceVersion")
    assert still == older, (
        f"a build-level override changed the project's stored sourceVersion to {still!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
