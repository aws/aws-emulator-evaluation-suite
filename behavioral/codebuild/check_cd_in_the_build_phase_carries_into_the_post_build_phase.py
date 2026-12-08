"""cd-in-the-build-phase-carries-into-the-post-build-phase."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cd-in-the-build-phase-carries-into-the-post-build-phase"
GROUP = "environment"
SERVICES = ["codebuild"]

_IMAGE = "aws/codebuild/standard:7.0"
_TAG = "cd-phase-scope"
_KEY = "source/bundle.zip"

# build changes directory in its first command and relies on it in the next two; post_build
# records the directory its own first command runs in.
_BUILDSPEC = """version: 0.2
env:
  exported-variables:
    - SRC_ROOT
    - BUILD_DIR
    - BUILD_READ
    - NEXT_DIR
phases:
  pre_build:
    commands:
      - export SRC_ROOT="$CODEBUILD_SRC_DIR"
  build:
    commands:
      - cd sub
      - export BUILD_DIR="$(pwd)"
      - export BUILD_READ="$(cat f.txt)"
  post_build:
    commands:
      - export NEXT_DIR="$(pwd)"
"""


def _teardown(undo, *gone: str):
    """Run ``undo`` at cleanup; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


def _remove_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _service_role(ctx, bucket: str) -> str:
    """A role only CodeBuild may assume, allowed to read the source bundle and nothing else."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-cb-cdscope-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": _TAG}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _remove_role(iam, role), "NoSuchEntity"))
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": ["s3:GetObject", "s3:GetObjectVersion"],
        "Resource": f"arn:aws:s3:::{bucket}/{_KEY}"}]}
    iam.put_role_policy(RoleName=role, PolicyName="read-source",
                        PolicyDocument=json.dumps(policy))
    return arn


def _empty_and_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _source_bucket(ctx, payload: bytes) -> str:
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-cb-cdscope-")
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": _TAG}]})
    s3.put_object(Bucket=bucket, Key=_KEY, Body=payload)
    return bucket


def _bundle(marker: str) -> bytes:
    """A zip holding buildspec.yml at its root and sub/f.txt beneath it."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("buildspec.yml", _BUILDSPEC)
        zf.writestr("sub/f.txt", marker)
    return buf.getvalue()


def _create_project(cb, args: dict) -> None:
    """CreateProject, waiting out a new role that CodeBuild cannot assume yet."""
    delay = 2.0
    for attempt in range(10):
        try:
            cb.create_project(**args)
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidInputException" or "sts:AssumeRole" not in err["Message"]:
                raise
            if attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 10.0)


def _bounded(ctx, want_s: float) -> float:
    left = ctx.time_left()
    return want_s if left is None else max(0.0, min(want_s, left - 30.0))


def _finish(ctx, cb, build_id: str, want_s: float) -> dict:
    """BatchGetBuilds until the build is complete; raises once the wait runs out."""
    deadline = time.monotonic() + _bounded(ctx, want_s)
    while True:
        build = cb.batch_get_builds(ids=[build_id])["builds"][0]
        if build["buildComplete"]:
            return build
        if time.monotonic() >= deadline:
            raise AssertionError(f"build still {build['buildStatus']!r} after the wait; "
                                 f"phases={[p['phaseType'] for p in build.get('phases', [])]!r}")
        time.sleep(2)


def _stop_and_settle(ctx, cb, build_id: str) -> None:
    """Stop a build still running and wait for it to end, so its role and bucket outlive it."""
    if not cb.batch_get_builds(ids=[build_id])["builds"][0]["buildComplete"]:
        cb.stop_build(id=build_id)
    _finish(ctx, cb, build_id, 120)


def _phase_report(build: dict) -> list:
    return [(p["phaseType"], p.get("phaseStatus"), [c.get("message") for c in p.get("contexts", [])])
            for p in build.get("phases", [])]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Buildspec 0.2 runs every command in one shell instance, so a cd in build carries to its next
    commands and on into post_build, which starts in the subdirectory, not CODEBUILD_SRC_DIR.

    Reference: https://docs.aws.amazon.com/codebuild/latest/userguide/build-spec-ref.html
    Reference: https://docs.aws.amazon.com/codebuild/latest/userguide/build-env-ref-cmd.html
    """
    cb = ctx.client("codebuild")
    marker = ctx.unique_name("subdir-file-")
    bucket = _source_bucket(ctx, _bundle(marker))
    role_arn = _service_role(ctx, bucket)
    name = ctx.unique_name("sim2real-cb-cdscope-")
    _create_project(cb, {
        "name": name,
        "source": {"type": "S3", "location": f"{bucket}/{_KEY}"},
        "artifacts": {"type": "NO_ARTIFACTS"},
        "environment": {"type": "LINUX_CONTAINER", "image": _IMAGE,
                        "computeType": "BUILD_GENERAL1_SMALL"},
        "serviceRole": role_arn,
        "timeoutInMinutes": 10,
        "logsConfig": {"cloudWatchLogs": {"status": "DISABLED"}},
        "tags": [{"key": "sim2real", "value": _TAG}],
    })
    ctx.on_cleanup(_teardown(lambda: cb.delete_project(name=name), "ResourceNotFoundException"))

    build_id = cb.start_build(projectName=name)["build"]["id"]
    ctx.on_cleanup(lambda: _stop_and_settle(ctx, cb, build_id))

    build = _finish(ctx, cb, build_id, 600)
    assert build["buildStatus"] == "SUCCEEDED", (
        f"build ended {build['buildStatus']!r}, expected SUCCEEDED; phases={_phase_report(build)!r}")

    exported = {v["name"]: v["value"] for v in build.get("exportedEnvironmentVariables", [])}
    assert set(exported) == {"SRC_ROOT", "BUILD_DIR", "BUILD_READ", "NEXT_DIR"}, (
        f"exportedEnvironmentVariables names are {sorted(exported)!r}, "
        f"expected the four the buildspec lists")
    root = exported["SRC_ROOT"]
    assert re.fullmatch(r"/[^\s]+", root) and not root.endswith("/"), (
        f"CODEBUILD_SRC_DIR read {root!r}, expected an absolute directory path")
    assert exported["BUILD_DIR"] == f"{root}/sub", (
        f"after cd sub the next command ran in {exported['BUILD_DIR']!r}, expected {root + '/sub'!r}")
    assert exported["BUILD_READ"] == marker, (
        f"cat f.txt after cd sub read {exported['BUILD_READ']!r}, expected the file's {marker!r}")
    assert exported["NEXT_DIR"] == f"{root}/sub", (
        f"post_build started in {exported['NEXT_DIR']!r}, expected the directory build left, "
        f"{root + '/sub'!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
