"""secondary-s3-source-unpacks-into-its-identifier-dir-and-the-project-buildspec-path-runs."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "secondary-s3-source-unpacks-into-its-identifier-dir-and-the-project-buildspec-path-runs"
GROUP = "build-environment"
SERVICES = ["codebuild"]

_IMAGE = "aws/codebuild/standard:7.0"
_UNSET = "__unset__"
_EXPORTS = ("WHICH_SPEC", "MAIN_DIR", "SIDE_DIR", "SIDE_TEXT", "MAIN_HAS_SIDE_FILE")

# The spec at ci/spec.yml is the one the project names; a root buildspec.yml sits beside it.
_PATH_SPEC = """version: 0.2
env:
  exported-variables:
    - WHICH_SPEC
    - MAIN_DIR
    - SIDE_DIR
    - SIDE_TEXT
    - MAIN_HAS_SIDE_FILE
phases:
  build:
    commands:
      - 'export WHICH_SPEC=ci-path'
      - 'export MAIN_DIR="${CODEBUILD_SRC_DIR-__unset__}"'
      - 'export SIDE_DIR="${CODEBUILD_SRC_DIR_SRC2-__unset__}"'
      - 'export SIDE_TEXT="$(cat "$CODEBUILD_SRC_DIR_SRC2/side.txt")"'
      - 'if test -e "$CODEBUILD_SRC_DIR/side.txt"; then export MAIN_HAS_SIDE_FILE=yes; else export MAIN_HAS_SIDE_FILE=no; fi'
"""
_ROOT_SPEC = """version: 0.2
env:
  exported-variables:
    - WHICH_SPEC
phases:
  build:
    commands:
      - 'export WHICH_SPEC=root-default'
"""


def _wait_s(ctx, cap: float) -> float:
    """A wait no longer than ``cap`` and the runner's remaining time less a margin."""
    left = ctx.time_left()
    return cap if left is None else max(5.0, min(cap, left - 20.0))


def _zip_bytes(files: dict[str, str]) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        for path, body in files.items():
            zf.writestr(path, body)
    return out.getvalue()


def _purge_bucket(s3, bucket: str) -> None:
    """Delete the objects this check wrote, then the bucket; NoSuchBucket means it is gone."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            doomed = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if doomed:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _purge_role(iam, role: str) -> None:
    try:
        for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
            iam.delete_role_policy(RoleName=role, PolicyName=policy)
        iam.delete_role(RoleName=role)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _purge_project(cb, name: str) -> None:
    try:
        cb.delete_project(name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _finish_build(cb, holder: dict) -> None:
    """Stop the build if it still runs and wait for its terminal state before its bucket goes."""
    build_id = holder.get("id")
    if not build_id:
        return
    builds = cb.batch_get_builds(ids=[build_id])["builds"]
    if not builds or builds[0].get("buildComplete"):
        return
    cb.stop_build(id=build_id)
    deadline = time.monotonic() + 45
    while time.monotonic() < deadline:
        builds = cb.batch_get_builds(ids=[build_id])["builds"]
        if not builds or builds[0].get("buildComplete"):
            return
        time.sleep(2)
    raise AssertionError(f"build {build_id!r} was not terminal 45 s after StopBuild")


def _create_project_when_role_trusted(cb, **kwargs) -> None:
    """CreateProject, retried while CodeBuild cannot yet assume the newly created role."""
    for attempt in range(10):
        try:
            cb.create_project(**kwargs)
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidInputException" or "assume" not in err.get("Message", "").lower():
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A secondary S3 source with identifier SRC2 unpacks into its own CODEBUILD_SRC_DIR_SRC2,
    apart from the primary's directory, and the project's buildspec path, not the root file, runs.

    Reference: https://docs.aws.amazon.com/codebuild/latest/userguide/sample-multi-in-out.html
    Reference: https://docs.aws.amazon.com/codebuild/latest/userguide/build-env-ref-env-vars.html
    Reference: https://docs.aws.amazon.com/codebuild/latest/userguide/build-spec-ref.html
    """
    cb = ctx.client("codebuild")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-cbsrc2-").lower()
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _purge_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket,
                          Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    side_text = ctx.unique_name("side-content-")
    s3.put_object(Bucket=bucket, Key="main.zip", Body=_zip_bytes({
        "ci/spec.yml": _PATH_SPEC, "buildspec.yml": _ROOT_SPEC, "main.txt": "primary"}))
    s3.put_object(Bucket=bucket, Key="side.zip", Body=_zip_bytes({"side.txt": side_text}))

    role = ctx.unique_name("sim2real-cbsrc2-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _purge_role(iam, role))
    iam.put_role_policy(RoleName=role, PolicyName="read-sources", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:GetObjectVersion"],
             "Resource": f"arn:aws:s3:::{bucket}/*"},
            {"Effect": "Allow", "Action": ["s3:GetBucketAcl", "s3:GetBucketLocation"],
             "Resource": f"arn:aws:s3:::{bucket}"},
        ]}))

    project = ctx.unique_name("sim2real-cbsrc2-")
    _create_project_when_role_trusted(
        cb, name=project,
        source={"type": "S3", "location": f"{bucket}/main.zip", "buildspec": "ci/spec.yml"},
        secondarySources=[{"type": "S3", "location": f"{bucket}/side.zip",
                           "sourceIdentifier": "SRC2"}],
        artifacts={"type": "NO_ARTIFACTS"},
        environment={"type": "LINUX_CONTAINER", "image": _IMAGE,
                     "computeType": "BUILD_GENERAL1_SMALL", "privilegedMode": False},
        serviceRole=role_arn,
        logsConfig={"cloudWatchLogs": {"status": "DISABLED"},
                    "s3Logs": {"status": "DISABLED"}},
        timeoutInMinutes=10,
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    ctx.on_cleanup(lambda: _purge_project(cb, project))

    holder: dict = {}
    ctx.on_cleanup(lambda: _finish_build(cb, holder))
    started = cb.start_build(projectName=project)["build"]
    holder["id"] = started["id"]
    assert re.fullmatch(
        rf"{re.escape(project)}:[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}",
        started["id"],
    ), f"StartBuild id is not <project>:<uuid>: {started['id']!r}"
    deadline = time.monotonic() + _wait_s(ctx, 600)
    while True:
        build = cb.batch_get_builds(ids=[started["id"]])["builds"][0]
        if build.get("buildComplete"):
            break
        assert time.monotonic() < deadline, (
            f"build still {build.get('buildStatus')!r} in {build.get('currentPhase')!r} "
            f"when the wait ran out"
        )
        time.sleep(2)

    phases = [(p.get("phaseType"), p.get("phaseStatus"), p.get("contexts"))
              for p in build.get("phases", [])]
    assert build["buildStatus"] == "SUCCEEDED", (
        f"the two-source build ended {build['buildStatus']!r}; {phases!r}"
    )
    got = {v["name"]: v.get("value") for v in build.get("exportedEnvironmentVariables") or []}
    assert got.get("WHICH_SPEC") == "ci-path", (
        f"the project's buildspec path ci/spec.yml did not run; exported {got!r}"
    )
    assert set(got) == set(_EXPORTS), (
        f"exported names {sorted(got)!r}, expected exactly ci/spec.yml's {sorted(_EXPORTS)!r}"
    )
    main_dir, side_dir = got["MAIN_DIR"], got["SIDE_DIR"]
    for label, path in (("CODEBUILD_SRC_DIR", main_dir), ("CODEBUILD_SRC_DIR_SRC2", side_dir)):
        assert path and path != _UNSET and re.fullmatch(r"/\S+", path), (
            f"{label} is not a set absolute path: {path!r}"
        )
    assert side_dir != main_dir, (
        f"the secondary source shares the primary directory {main_dir!r}"
    )
    assert got["SIDE_TEXT"] == side_text, (
        f"side.txt under CODEBUILD_SRC_DIR_SRC2 held {got['SIDE_TEXT']!r}, expected "
        f"{side_text!r}"
    )
    assert got["MAIN_HAS_SIDE_FILE"] == "no", (
        f"the secondary zip's side.txt also appeared in the primary directory: "
        f"{got['MAIN_HAS_SIDE_FILE']!r}"
    )
    secondaries = [(s.get("type"), s.get("sourceIdentifier")) for s in build.get("secondarySources", [])]
    assert secondaries == [("S3", "SRC2")], (
        f"BatchGetBuilds secondarySources were {secondaries!r}, expected [('S3', 'SRC2')]"
    )
    assert build["source"].get("buildspec") == "ci/spec.yml", (
        f"the build's source buildspec is {build['source'].get('buildspec')!r}, expected "
        f"'ci/spec.yml'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
