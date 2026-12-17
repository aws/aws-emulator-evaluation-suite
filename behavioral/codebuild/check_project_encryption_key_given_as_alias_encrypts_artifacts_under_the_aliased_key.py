"""project-encryption-key-given-as-alias-encrypts-artifacts-under-the-aliased-key."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "project-encryption-key-given-as-alias-encrypts-artifacts-under-the-aliased-key"
GROUP = "artifacts-encryption"
SERVICES = ["codebuild"]

_IMAGE = "aws/codebuild/amazonlinux-x86_64-standard:5.0"
_FINAL = {"SUCCEEDED", "FAILED", "FAULT", "TIMED_OUT", "STOPPED"}
_SPEC = """version: 0.2
phases:
  build:
    commands:
      - mkdir -p out
      - printf 'keyed by alias' > out/payload.txt
artifacts:
  base-directory: out
  files:
    - payload.txt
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


def _retire_key(kms, key_id: str) -> None:
    """Schedule the key's deletion; a key already pending deletion is confirmed by a read."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "NotFoundException":
            return
        if code == "KMSInvalidStateException":
            if kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"] == "PendingDeletion":
                return
        raise


def _empty_and_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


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
    """A project whose encryptionKey is a customer key's alias/<name> uploads its build artifact
    SSE-KMS encrypted under the key that alias names.

    Reference: https://docs.aws.amazon.com/codebuild/latest/APIReference/API_CreateProject.html
    Reference: https://docs.aws.amazon.com/codebuild/latest/userguide/create-project.html
    """
    kms = ctx.client("kms")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    cb = ctx.client("codebuild")

    key_arn = kms.create_key(Description=f"sim2real {CHECK}",
                             Tags=[{"TagKey": "sim2real", "TagValue": CHECK}])["KeyMetadata"]["Arn"]
    ctx.on_cleanup(lambda: _retire_key(kms, key_arn))
    assert re.fullmatch(rf"arn:[^:]+:kms:{re.escape(ctx.region)}:{ctx.account}:key/[0-9a-f-]{{36}}",
                        key_arn), f"CreateKey answered key ARN of unexpected form: {key_arn!r}"
    alias = "alias/" + ctx.unique_name("sim2real-cbalias-")
    kms.create_alias(AliasName=alias, TargetKeyId=key_arn)
    ctx.on_cleanup(_teardown(lambda: kms.delete_alias(AliasName=alias), "NotFoundException"))

    bucket = ctx.unique_name("sim2real-cbalias-").lower()
    placement = ({} if ctx.region == "us-east-1"
                 else {"CreateBucketConfiguration": {"LocationConstraint": ctx.region}})
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    role_name = ctx.unique_name("sim2real-cbalias-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role_name, PolicyName="upload-sealed", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{bucket}/*"},
            {"Effect": "Allow", "Action": ["s3:GetBucketAcl", "s3:GetBucketLocation"],
             "Resource": f"arn:aws:s3:::{bucket}"},
            {"Effect": "Allow",
             "Action": ["kms:GenerateDataKey", "kms:Encrypt", "kms:Decrypt", "kms:DescribeKey"],
             "Resource": key_arn},
        ],
    }))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="upload-sealed"),
        "NoSuchEntity"))

    project = ctx.unique_name("sim2real-cbalias-")
    for attempt in range(10):
        try:
            cb.create_project(
                name=project,
                source={"type": "NO_SOURCE", "buildspec": _SPEC},
                artifacts={"type": "S3", "location": bucket, "name": "bundle",
                           "packaging": "NONE", "namespaceType": "NONE"},
                environment={"type": "LINUX_CONTAINER", "image": _IMAGE,
                             "computeType": "BUILD_GENERAL1_SMALL"},
                serviceRole=role_arn,
                encryptionKey=alias,
                timeoutInMinutes=5,
                logsConfig={"cloudWatchLogs": {"status": "DISABLED"}},
                tags=[{"key": "sim2real", "value": CHECK}],
            )
            break
        except ClientError as exc:
            # A role created moments ago may not yet be assumable by CodeBuild.
            if exc.response["Error"]["Code"] != "InvalidInputException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: cb.delete_project(name=project), "ResourceNotFoundException"))

    stored_key = cb.batch_get_projects(names=[project])["projects"][0].get("encryptionKey")

    build_id = None
    for attempt in range(10):
        try:
            build_id = cb.start_build(projectName=project)["build"]["id"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInputException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(lambda b=build_id: _settle(cb, b))
    left = ctx.time_left()
    budget = 600.0 if left is None else max(30.0, min(600.0, left - 120.0))
    deadline = time.monotonic() + budget
    while True:
        build = cb.batch_get_builds(ids=[build_id])["builds"][0]
        if build["buildStatus"] in _FINAL:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"build still {build['buildStatus']!r} after {budget:.0f}s")
        time.sleep(2)
    assert build["buildStatus"] == "SUCCEEDED", (
        f"the build ended {build['buildStatus']!r}; phases "
        f"{[(p['phaseType'], p.get('phaseStatus'), p.get('contexts')) for p in build.get('phases', [])]!r}"
    )

    head = s3.head_object(Bucket=bucket, Key="bundle/payload.txt")
    sealed = (head.get("ServerSideEncryption"), head.get("SSEKMSKeyId"))
    assert sealed == ("aws:kms", key_arn), (
        f"the artifact carries encryption {sealed!r}, expected aws:kms under the aliased key"
    )
    body = s3.get_object(Bucket=bucket, Key="bundle/payload.txt")["Body"].read()
    assert body == b"keyed by alias", f"the artifact holds {body!r}"
    partition = key_arn.split(":", 2)[1]
    alias_arn = f"arn:{partition}:kms:{ctx.region}:{ctx.account}:{alias}"
    assert stored_key == alias_arn, (
        f"BatchGetProjects reads encryptionKey {stored_key!r}, build used {build.get('encryptionKey')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
