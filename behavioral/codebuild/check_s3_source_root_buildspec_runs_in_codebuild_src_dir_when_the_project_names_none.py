"""s3-source-root-buildspec-runs-in-codebuild-src-dir-when-the-project-names-none."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-source-root-buildspec-runs-in-codebuild-src-dir-when-the-project-names-none"
GROUP = "build-environment"
SERVICES = ["codebuild"]

_IMAGE = "aws/codebuild/standard:7.0"
_UNSET = "__unset__"
_ROOT_SPEC = """version: 0.2
env:
  exported-variables:
    - SEEN_PWD
    - SEEN_SRC_DIR
    - SEEN_APP_TEXT
    - SEEN_SPEC
phases:
  build:
    commands:
      - 'export SEEN_SPEC=source-root'
      - 'export SEEN_PWD="$(pwd)"'
      - 'export SEEN_SRC_DIR="${CODEBUILD_SRC_DIR-__unset__}"'
      - 'export SEEN_APP_TEXT="$(cat app.txt)"'
"""


def _wait_s(ctx, cap: float) -> float:
    """A wait no longer than ``cap`` and the runner's remaining time less a margin."""
    left = ctx.time_left()
    return cap if left is None else max(5.0, min(cap, left - 20.0))


def _zip(files: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, text in files.items():
            zf.writestr(name, text)
    return buf.getvalue()


def _remove_bucket(s3, bucket: str) -> None:
    """Delete every object in ``bucket``, then the bucket; NoSuchBucket means it is gone."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _remove_role(iam, role: str) -> None:
    try:
        for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
            iam.delete_role_policy(RoleName=role, PolicyName=name)
        iam.delete_role(RoleName=role)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _remove_project(cb, name: str) -> None:
    try:
        cb.delete_project(name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _settle_build(cb, holder: dict) -> None:
    """Stop a build still running and wait until it is terminal, so its bucket outlives it."""
    build_id = holder.get("id")
    if not build_id:
        return
    found = cb.batch_get_builds(ids=[build_id])["builds"]
    if not found or found[0].get("buildComplete"):
        return
    cb.stop_build(id=build_id)
    deadline = time.monotonic() + 45
    while time.monotonic() < deadline:
        found = cb.batch_get_builds(ids=[build_id])["builds"]
        if not found or found[0].get("buildComplete"):
            return
        time.sleep(2)
    raise AssertionError(f"build {build_id!r} was not terminal 45 s after StopBuild")


def _make_project(cb, **kwargs) -> None:
    """CreateProject, retried while the fresh role's trust is not yet visible to CodeBuild."""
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
    """A project with an S3 zip source and no buildspec runs the zip's root buildspec.yml, whose
    commands start in CODEBUILD_SRC_DIR and read the zip's files there.

    Reference: https://docs.aws.amazon.com/codebuild/latest/userguide/build-spec-ref.html
    Reference: https://docs.aws.amazon.com/codebuild/latest/userguide/build-env-ref-env-vars.html
    """
    cb = ctx.client("codebuild")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-cbroot-").lower()
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _remove_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket,
                          Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    app_text = ctx.unique_name("app-content-")
    key = "src/app.zip"
    s3.put_object(Bucket=bucket, Key=key,
                  Body=_zip({"buildspec.yml": _ROOT_SPEC, "app.txt": app_text}))

    role = ctx.unique_name("sim2real-cbroot-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _remove_role(iam, role))
    iam.put_role_policy(RoleName=role, PolicyName="read-source", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:GetObjectVersion"],
             "Resource": f"arn:aws:s3:::{bucket}/*"},
            {"Effect": "Allow", "Action": ["s3:GetBucketAcl", "s3:GetBucketLocation"],
             "Resource": f"arn:aws:s3:::{bucket}"},
        ]}))

    project = ctx.unique_name("sim2real-cbroot-")
    _make_project(
        cb, name=project,
        source={"type": "S3", "location": f"{bucket}/{key}"},
        artifacts={"type": "NO_ARTIFACTS"},
        environment={"type": "LINUX_CONTAINER", "image": _IMAGE,
                     "computeType": "BUILD_GENERAL1_SMALL", "privilegedMode": False},
        serviceRole=role_arn,
        logsConfig={"cloudWatchLogs": {"status": "DISABLED"},
                    "s3Logs": {"status": "DISABLED"}},
        timeoutInMinutes=10,
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    ctx.on_cleanup(lambda: _remove_project(cb, project))

    stored = cb.batch_get_projects(names=[project])["projects"]
    assert len(stored) == 1 and not stored[0]["source"].get("buildspec"), (
        f"the project must carry no buildspec of its own; BatchGetProjects source is "
        f"{[p.get('source') for p in stored]!r}"
    )

    holder: dict = {}
    ctx.on_cleanup(lambda: _settle_build(cb, holder))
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
        f"the build from the source's own buildspec ended {build['buildStatus']!r}; {phases!r}"
    )
    seen = {v["name"]: v.get("value") for v in build.get("exportedEnvironmentVariables") or []}
    assert seen.get("SEEN_SPEC") == "source-root", (
        f"the zip's root buildspec.yml did not run: exported variables were {seen!r}"
    )
    src_dir = seen.get("SEEN_SRC_DIR")
    assert src_dir and src_dir != _UNSET and re.fullmatch(r"/\S+", src_dir), (
        f"CODEBUILD_SRC_DIR is not a non-empty absolute path: {src_dir!r}"
    )
    assert seen.get("SEEN_PWD") == src_dir, (
        f"the build's commands started in {seen.get('SEEN_PWD')!r}, not CODEBUILD_SRC_DIR "
        f"{src_dir!r}"
    )
    assert seen.get("SEEN_APP_TEXT") == app_text, (
        f"cat app.txt in the working directory printed {seen.get('SEEN_APP_TEXT')!r}, "
        f"expected the zip's {app_text!r}"
    )
    assert build["source"]["type"] == "S3" and not build["source"].get("buildspec"), (
        f"the build must have run from the S3 source with no buildspec override: "
        f"{build['source']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
