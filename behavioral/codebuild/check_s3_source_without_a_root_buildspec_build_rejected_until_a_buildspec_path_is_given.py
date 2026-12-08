"""s3-source-without-a-root-buildspec-build-rejected-until-a-buildspec-path-is-given."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-source-without-a-root-buildspec-build-rejected-until-a-buildspec-path-is-given"
GROUP = "build-environment"
SERVICES = ["codebuild"]

_IMAGE = "aws/codebuild/standard:7.0"
_NESTED_SPEC = """version: 0.2
env:
  exported-variables:
    - RAN_SPEC
    - READ_TEXT
phases:
  build:
    commands:
      - 'export RAN_SPEC=nested'
      - 'export READ_TEXT="$(cat data.txt)"'
"""


def _cap(ctx, seconds: float) -> float:
    """``seconds``, cut to what the runner has left less a margin for teardown."""
    left = ctx.time_left()
    return seconds if left is None else max(5.0, min(seconds, left - 20.0))


def _archive(entries: dict[str, str]) -> bytes:
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w", zipfile.ZIP_DEFLATED) as zf:
        for member, text in entries.items():
            zf.writestr(member, text)
    return raw.getvalue()


def _drop_bucket(s3, bucket: str) -> None:
    """Remove the bucket's objects and then the bucket; NoSuchBucket means it is gone."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            objs = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _drop_role(iam, role: str) -> None:
    try:
        for inline in iam.list_role_policies(RoleName=role)["PolicyNames"]:
            iam.delete_role_policy(RoleName=role, PolicyName=inline)
        iam.delete_role(RoleName=role)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _drop_project(cb, name: str) -> None:
    try:
        cb.delete_project(name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _end_build(cb, slot: dict) -> None:
    """StopBuild on a build still running, then wait until it is terminal."""
    build_id = slot.get("id")
    if not build_id:
        return
    seen = cb.batch_get_builds(ids=[build_id])["builds"]
    if not seen or seen[0].get("buildComplete"):
        return
    cb.stop_build(id=build_id)
    deadline = time.monotonic() + 45
    while time.monotonic() < deadline:
        seen = cb.batch_get_builds(ids=[build_id])["builds"]
        if not seen or seen[0].get("buildComplete"):
            return
        time.sleep(2)
    raise AssertionError(f"build {build_id!r} was not terminal 45 s after StopBuild")


def _project_with_role_retry(cb, **kwargs) -> None:
    """CreateProject, retried while CodeBuild cannot yet assume the role just created."""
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


def _build_to_end(ctx, cb, project: str, **override) -> dict:
    slot: dict = {}
    ctx.on_cleanup(lambda s=slot: _end_build(cb, s))
    slot["id"] = cb.start_build(projectName=project, **override)["build"]["id"]
    assert re.fullmatch(
        rf"{re.escape(project)}:[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}",
        slot["id"],
    ), f"StartBuild id is not <project>:<uuid>: {slot['id']!r}"
    deadline = time.monotonic() + _cap(ctx, 600)
    while True:
        build = cb.batch_get_builds(ids=[slot["id"]])["builds"][0]
        if build.get("buildComplete"):
            return build
        assert time.monotonic() < deadline, (
            f"build still {build.get('buildStatus')!r} in {build.get('currentPhase')!r} "
            f"when the wait ran out"
        )
        time.sleep(2)


def _phase_table(build: dict) -> list:
    return [(p.get("phaseType"), p.get("phaseStatus"),
             [c.get("statusCode") for c in p.get("contexts") or []])
            for p in build.get("phases", [])]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An S3 source with no buildspec.yml at its root, on a project that names none, fails the build
    with no command run; the same zip builds once StartBuild names the nested buildspec path.

    Reference: https://docs.aws.amazon.com/codebuild/latest/userguide/build-spec-ref.html
    """
    cb = ctx.client("codebuild")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-cbnospec-").lower()
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket,
                          Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    data_text = ctx.unique_name("data-")
    s3.put_object(Bucket=bucket, Key="bundle.zip", Body=_archive(
        {"tools/buildspec.yml": _NESTED_SPEC, "data.txt": data_text}))

    role = ctx.unique_name("sim2real-cbnospec-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _drop_role(iam, role))
    iam.put_role_policy(RoleName=role, PolicyName="source-read", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:GetObjectVersion"],
             "Resource": f"arn:aws:s3:::{bucket}/*"},
            {"Effect": "Allow", "Action": ["s3:GetBucketAcl", "s3:GetBucketLocation"],
             "Resource": f"arn:aws:s3:::{bucket}"},
        ]}))

    project = ctx.unique_name("sim2real-cbnospec-")
    _project_with_role_retry(
        cb, name=project,
        source={"type": "S3", "location": f"{bucket}/bundle.zip"},
        artifacts={"type": "NO_ARTIFACTS"},
        environment={"type": "LINUX_CONTAINER", "image": _IMAGE,
                     "computeType": "BUILD_GENERAL1_SMALL", "privilegedMode": False},
        serviceRole=role_arn,
        logsConfig={"cloudWatchLogs": {"status": "DISABLED"},
                    "s3Logs": {"status": "DISABLED"}},
        timeoutInMinutes=10,
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_project(cb, project))

    refused = _build_to_end(ctx, cb, project)
    table = _phase_table(refused)
    assert refused["buildStatus"] == "FAILED", (
        f"a source with no root buildspec built as {refused['buildStatus']!r}; phases {table!r}"
    )
    failed = [p for p in refused.get("phases", []) if p.get("phaseStatus") == "FAILED"]
    assert [p["phaseType"] for p in failed] == ["DOWNLOAD_SOURCE"], (
        f"the refusal must land in DOWNLOAD_SOURCE alone; phases {table!r}"
    )
    contexts = failed[0].get("contexts") or []
    assert [c.get("statusCode") for c in contexts] == ["YAML_FILE_ERROR"], (
        f"DOWNLOAD_SOURCE contexts were {contexts!r}, expected one YAML_FILE_ERROR"
    )
    message = contexts[0].get("message")
    assert message == "YAML file does not exist", (
        f"the YAML_FILE_ERROR message was {message!r}, expected 'YAML file does not exist'"
    )
    ran = {p["phaseType"] for p in refused.get("phases", [])}
    assert not ran & {"INSTALL", "PRE_BUILD", "BUILD", "POST_BUILD"}, (
        f"command phases ran without a buildspec: {table!r}"
    )
    assert not refused.get("exportedEnvironmentVariables"), (
        f"a build with no buildspec exported {refused.get('exportedEnvironmentVariables')!r}"
    )

    restored = _build_to_end(ctx, cb, project, buildspecOverride="tools/buildspec.yml")
    assert restored["buildStatus"] == "SUCCEEDED", (
        f"the same zip with buildspecOverride tools/buildspec.yml ended "
        f"{restored['buildStatus']!r}; phases {_phase_table(restored)!r}"
    )
    out = {v["name"]: v.get("value") for v in restored.get("exportedEnvironmentVariables") or []}
    assert out == {"RAN_SPEC": "nested", "READ_TEXT": data_text}, (
        f"the nested buildspec exported {out!r}, expected RAN_SPEC 'nested' and the zip's "
        f"data.txt {data_text!r}"
    )
    stored = cb.batch_get_projects(names=[project])["projects"]
    assert len(stored) == 1 and not stored[0]["source"].get("buildspec"), (
        f"the per-build override must leave the project without a buildspec: "
        f"{[p.get('source') for p in stored]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
