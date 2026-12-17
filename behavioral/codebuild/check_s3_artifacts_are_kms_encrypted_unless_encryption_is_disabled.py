"""s3-artifacts-are-kms-encrypted-unless-encryption-is-disabled."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-artifacts-are-kms-encrypted-unless-encryption-is-disabled"
GROUP = "artifacts-encryption"
SERVICES = ["codebuild"]

_IMAGE = "aws/codebuild/amazonlinux-x86_64-standard:5.0"
_FINAL = {"SUCCEEDED", "FAILED", "FAULT", "TIMED_OUT", "STOPPED"}
_SPEC = """version: 0.2
phases:
  build:
    commands:
      - printf 'sealed-%s' "$CODEBUILD_BUILD_NUMBER" > note.txt
artifacts:
  files:
    - note.txt
"""


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_and_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _create_project(cb, **request) -> None:
    for attempt in range(10):
        try:
            cb.create_project(**request)
            return
        except ClientError as exc:
            # A role created moments ago may not yet be assumable by CodeBuild.
            if exc.response["Error"]["Code"] != "InvalidInputException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))


def _finished(ctx, cb, build_id: str) -> dict:
    """The build once it reaches a final status, polled within the check's remaining time."""
    left = ctx.time_left()
    budget = 600.0 if left is None else max(30.0, min(600.0, left - 120.0))
    deadline = time.monotonic() + budget
    while True:
        build = cb.batch_get_builds(ids=[build_id])["builds"][0]
        if build["buildStatus"] in _FINAL:
            return build
        if time.monotonic() > deadline:
            raise AssertionError(f"build still {build['buildStatus']!r} after {budget:.0f}s")
        time.sleep(2)


def _settle(cb, build_id: str) -> None:
    """Stop the build if it still runs and wait (bounded) for its final status."""
    deadline = time.monotonic() + 45
    stopped = False
    while True:
        status = cb.batch_get_builds(ids=[build_id])["builds"][0]["buildStatus"]
        if status in _FINAL:
            return
        if not stopped:
            cb.stop_build(id=build_id)
            stopped = True
        if time.monotonic() > deadline:
            raise AssertionError(f"build {build_id!r} still {status!r} at cleanup's deadline")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A project whose S3 artifacts leave encryptionDisabled unset reads it back false and uploads
    its artifact SSE-KMS encrypted; the twin project with it true uploads under the bucket default.

    Reference: https://docs.aws.amazon.com/codebuild/latest/APIReference/API_ProjectArtifacts.html
    Reference: https://docs.aws.amazon.com/codebuild/latest/userguide/create-project.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    cb = ctx.client("codebuild")

    bucket = ctx.unique_name("sim2real-cbseal-").lower()
    placement = ({} if ctx.region == "us-east-1"
                 else {"CreateBucketConfiguration": {"LocationConstraint": ctx.region}})
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    role_name = ctx.unique_name("sim2real-cbseal-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role_name, PolicyName="upload", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{bucket}/*"},
            {"Effect": "Allow", "Action": ["s3:GetBucketAcl", "s3:GetBucketLocation"],
             "Resource": f"arn:aws:s3:::{bucket}"},
        ],
    }))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="upload"), "NoSuchEntity"))

    projects = {"default": ctx.unique_name("sim2real-cbseal-on-"),
                "disabled": ctx.unique_name("sim2real-cbseal-off-")}
    for variant, project in projects.items():
        artifacts = {"type": "S3", "location": bucket, "path": variant, "name": "drop",
                     "packaging": "NONE", "namespaceType": "NONE"}
        if variant == "disabled":
            artifacts["encryptionDisabled"] = True
        _create_project(
            cb, name=project,
            source={"type": "NO_SOURCE", "buildspec": _SPEC},
            artifacts=artifacts,
            environment={"type": "LINUX_CONTAINER", "image": _IMAGE,
                         "computeType": "BUILD_GENERAL1_SMALL"},
            serviceRole=role_arn,
            timeoutInMinutes=5,
            logsConfig={"cloudWatchLogs": {"status": "DISABLED"}},
            tags=[{"key": "sim2real", "value": CHECK}],
        )
        ctx.on_cleanup(_teardown(lambda p=project: cb.delete_project(name=p),
                                 "ResourceNotFoundException"))

    held = {p["name"]: p["artifacts"] for p in
            cb.batch_get_projects(names=list(projects.values()))["projects"]}
    flags = {v: held.get(p, {}).get("encryptionDisabled") for v, p in projects.items()}
    assert flags == {"default": False, "disabled": True}, (
        f"BatchGetProjects reads artifacts.encryptionDisabled as {flags!r}"
    )

    builds = {}
    for variant, project in projects.items():
        build_id = cb.start_build(projectName=project)["build"]["id"]
        ctx.on_cleanup(lambda b=build_id: _settle(cb, b))
        builds[variant] = build_id
    ends = {v: _finished(ctx, cb, b)["buildStatus"] for v, b in builds.items()}
    assert ends == {"default": "SUCCEEDED", "disabled": "SUCCEEDED"}, f"the builds ended {ends!r}"

    sealed = {}
    for variant in projects:
        key = f"{variant}/drop/note.txt"
        head = s3.head_object(Bucket=bucket, Key=key)
        sealed[variant] = head.get("ServerSideEncryption")
        body = s3.get_object(Bucket=bucket, Key=key)["Body"].read().decode()
        assert body == "sealed-1", f"the {variant} artifact holds {body!r}, expected 'sealed-1'"
    assert sealed == {"default": "aws:kms", "disabled": "AES256"}, (
        f"the uploaded artifacts carry server-side encryption {sealed!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
