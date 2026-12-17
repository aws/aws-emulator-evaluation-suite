"""project-source-version-pins-s3-object-until-a-build-overrides-it."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "project-source-version-pins-s3-object-until-a-build-overrides-it"
GROUP = "source-version"
SERVICES = ["codebuild"]

_IMAGE = "aws/codebuild/amazonlinux-x86_64-standard:5.0"
_KEY = "bundle/input.zip"
_BUILDSPEC = "\n".join([
    "version: 0.2",
    "env:",
    "  exported-variables:",
    "    - MARKER",
    "phases:",
    "  build:",
    "    commands:",
    "      - test -f marker.txt",
    "      - export MARKER=\"$(cat marker.txt)\"",
])


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _zip_with(marker: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("marker.txt", marker)
    return buf.getvalue()


def _drop_bucket(s3, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket."""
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


def _make_role(ctx, iam, bucket: str) -> str:
    name = ctx.unique_name("sim2real-cb-srcver-role-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["s3:GetObject", "s3:GetObjectVersion", "s3:GetBucketAcl",
                   "s3:GetBucketLocation"],
        "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]}]}
    iam.put_role_policy(RoleName=name, PolicyName="source-read",
                        PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="source-read"),
        "NoSuchEntity"))
    return arn


def _create_project(cb, **request) -> None:
    """CreateProject, waiting out a fresh role that CodeBuild cannot assume yet."""
    for attempt in range(10):
        try:
            cb.create_project(**request)
            return
        except ClientError as exc:
            msg = exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] != "InvalidInputException" or "role" not in msg.lower():
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))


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


def _marker(build: dict) -> str:
    assert build["buildStatus"] == "SUCCEEDED", (
        f"build ended {build['buildStatus']!r}; phases "
        f"{[(p.get('phaseType'), p.get('phaseStatus')) for p in build.get('phases', [])]!r}")
    exported = {v["name"]: v.get("value") for v in build.get("exportedEnvironmentVariables", [])}
    assert "MARKER" in exported, f"the build exported {sorted(exported)!r}, not MARKER"
    return exported["MARKER"]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A project-level S3 sourceVersion holds its builds to that object version after an
    overwrite, a build-level sourceVersion wins over it, and a project naming none builds the latest.

    Reference: https://docs.aws.amazon.com/codebuild/latest/APIReference/API_CreateProject.html
    Reference: https://docs.aws.amazon.com/codebuild/latest/userguide/sample-source-version.html"""
    cb = ctx.client("codebuild")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    tag = [{"key": "sim2real", "value": CHECK}]

    bucket = ctx.unique_name("sim2real-cb-srcver-").lower().replace("_", "-")[:63]
    create = {"Bucket": bucket}
    # us-east-1 is the one Region where CreateBucket refuses a LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})

    first, second = ctx.unique_name("first-"), ctx.unique_name("second-")
    assert first != second, "the two markers must differ"
    v1 = s3.put_object(Bucket=bucket, Key=_KEY, Body=_zip_with(first))["VersionId"]
    v2 = s3.put_object(Bucket=bucket, Key=_KEY, Body=_zip_with(second))["VersionId"]
    assert v1 and v2 and v1 != v2, "the overwrite must mint a second object version"

    role_arn = _make_role(ctx, iam, bucket)
    common = dict(
        source={"type": "S3", "location": f"{bucket}/{_KEY}", "buildspec": _BUILDSPEC},
        artifacts={"type": "NO_ARTIFACTS"}, serviceRole=role_arn,
        environment={"type": "LINUX_CONTAINER", "computeType": "BUILD_GENERAL1_SMALL",
                     "image": _IMAGE, "privilegedMode": False},
        logsConfig={"cloudWatchLogs": {"status": "DISABLED"}}, tags=tag)

    pinned = ctx.unique_name("sim2real-cb-pinned-")[:150]
    _create_project(cb, name=pinned, sourceVersion=v1, **common)
    ctx.on_cleanup(_teardown(lambda: cb.delete_project(name=pinned), "ResourceNotFoundException"))
    floating = ctx.unique_name("sim2real-cb-floating-")[:150]
    _create_project(cb, name=floating, **common)
    ctx.on_cleanup(_teardown(lambda: cb.delete_project(name=floating),
                             "ResourceNotFoundException"))

    held = cb.start_build(projectName=pinned)["build"]["id"]
    ctx.on_cleanup(lambda: _stop_if_running(cb, held))
    overridden = cb.start_build(projectName=pinned, sourceVersion=v2)["build"]["id"]
    ctx.on_cleanup(lambda: _stop_if_running(cb, overridden))
    latest = cb.start_build(projectName=floating)["build"]["id"]
    ctx.on_cleanup(lambda: _stop_if_running(cb, latest))

    builds = _finish(cb, [held, overridden, latest])

    assert _marker(builds[held]) == first, (
        f"a build of the project pinned to the first version read {_marker(builds[held])!r}, "
        f"expected {first!r}")
    assert builds[held].get("sourceVersion") == v1, (
        "the pinned project's build reports a sourceVersion other than the project's version id")
    assert _marker(builds[overridden]) == second, (
        f"a build-level sourceVersion of the second version read "
        f"{_marker(builds[overridden])!r}, expected {second!r}")
    assert builds[overridden].get("sourceVersion") == v2, (
        "the overriding build reports a sourceVersion other than the one it was started with")
    assert _marker(builds[latest]) == second, (
        f"a build of the project naming no sourceVersion read {_marker(builds[latest])!r}, "
        f"expected the latest object's {second!r}")
    assert not builds[latest].get("sourceVersion"), (
        "a build of the unpinned project reports a sourceVersion it was never given")

    projects = {p["name"]: p for p in cb.batch_get_projects(names=[pinned, floating])["projects"]}
    assert projects[pinned].get("sourceVersion") == v1, (
        "the build-level override changed the pinned project's own sourceVersion")
    assert "sourceVersion" not in projects[floating], (
        f"the unpinned project now holds sourceVersion {projects[floating].get('sourceVersion')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
