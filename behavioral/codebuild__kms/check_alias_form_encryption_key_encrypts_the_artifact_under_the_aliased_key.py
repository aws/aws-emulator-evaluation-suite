"""alias-form-encryption-key-encrypts-the-artifact-under-the-aliased-key."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "alias-form-encryption-key-encrypts-the-artifact-under-the-aliased-key"
GROUP = "artifact-encryption"
SERVICES = ["codebuild", "kms"]

_LABEL = "codebuild-alias-artifact-key"
_IMAGE = "aws/codebuild/standard:7.0"


def _guard(undo, *gone_codes: str):
    """Wrap a delete so only the resource's own not-found codes count as already gone."""

    def run_it() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run_it


def _retire_key(kms, key_id: str) -> None:
    state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
    if state != "PendingDeletion":
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _drop_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _halt_build(cb, holder: dict) -> None:
    """Stop the build if it is still running, then wait until CodeBuild reports it complete."""
    if not holder.get("id"):
        return
    if not cb.batch_get_builds(ids=[holder["id"]])["builds"][0].get("buildComplete"):
        try:
            cb.stop_build(id=holder["id"])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInputException":
                raise
    deadline = time.monotonic() + 45
    while True:
        if cb.batch_get_builds(ids=[holder["id"]])["builds"][0].get("buildComplete"):
            return
        if time.monotonic() > deadline:
            raise AssertionError("build did not reach a complete state within 45 s of StopBuild")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A project whose encryptionKey is alias/<name> stores the alias ARN, keeps artifact
    encryption on by default, and its S3 artifact is encrypted under the key the alias names.

    Reference: https://docs.aws.amazon.com/codebuild/latest/APIReference/API_CreateProject.html
    """
    kms = ctx.client("kms")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    cb = ctx.client("codebuild")

    key = kms.create_key(
        Description="sim2real codebuild artifact key",
        Tags=[{"TagKey": "sim2real", "TagValue": _LABEL}],
    )["KeyMetadata"]
    ctx.on_cleanup(lambda k=key["KeyId"]: _retire_key(kms, k))
    alias = ctx.unique_name("alias/sim2real-xsvc-cbalias-")
    kms.create_alias(AliasName=alias, TargetKeyId=key["KeyId"])
    ctx.on_cleanup(_guard(lambda: kms.delete_alias(AliasName=alias), "NotFoundException"))

    bucket = ctx.unique_name("sim2real-xsvc-cbalias-")
    create = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_guard(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": _LABEL}]})

    role = ctx.unique_name("sim2real-xsvc-cbalias-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": _LABEL}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_guard(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="artifact-write", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{bucket}/*"},
            {"Effect": "Allow", "Action": ["s3:GetBucketAcl", "s3:GetBucketLocation"],
             "Resource": f"arn:aws:s3:::{bucket}"},
            {"Effect": "Allow",
             "Action": ["kms:GenerateDataKey", "kms:Encrypt", "kms:Decrypt", "kms:DescribeKey"],
             "Resource": key["Arn"]},
        ],
    }))

    token = ctx.unique_name("sealed-")
    buildspec = (
        "version: 0.2\n"
        "phases:\n"
        "  build:\n"
        "    commands:\n"
        f"      - printf '%s' '{token}' > sealed.txt\n"
        "artifacts:\n"
        "  files:\n"
        "    - sealed.txt\n"
    )
    name = ctx.unique_name("sim2real-xsvc-cbalias-proj-")
    for attempt in range(10):
        try:
            cb.create_project(
                name=name,
                source={"type": "NO_SOURCE", "buildspec": buildspec},
                artifacts={"type": "S3", "location": bucket, "name": "out",
                           "packaging": "NONE", "namespaceType": "NONE"},
                environment={"type": "LINUX_CONTAINER", "image": _IMAGE,
                             "computeType": "BUILD_GENERAL1_SMALL"},
                serviceRole=role_arn,
                encryptionKey=alias,
                logsConfig={"cloudWatchLogs": {"status": "DISABLED"},
                            "s3Logs": {"status": "DISABLED"}},
                timeoutInMinutes=5,
                tags=[{"key": "sim2real", "value": _LABEL}],
            )
            break
        except ClientError as exc:
            # A just-created role can be refused as not assumable until IAM propagates.
            if exc.response["Error"]["Code"] != "InvalidInputException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_guard(lambda: cb.delete_project(name=name), "ResourceNotFoundException"))

    stored = cb.batch_get_projects(names=[name])["projects"][0]
    alias_arn = f"arn:aws:kms:{ctx.region}:{ctx.account}:{alias}"
    assert stored["encryptionKey"] == alias_arn, (
        f"the alias form should be stored as the alias ARN; got {stored['encryptionKey']!r}"
    )
    assert stored["artifacts"].get("encryptionDisabled") is False, (
        f"encryptionDisabled was not sent, so it should read false; "
        f"artifacts were {stored['artifacts']!r}"
    )

    holder: dict = {}
    ctx.on_cleanup(lambda: _halt_build(cb, holder))
    holder["id"] = cb.start_build(projectName=name)["build"]["id"]
    deadline = time.monotonic() + min(600.0, (ctx.time_left() or 900.0) - 120)
    while True:
        build = cb.batch_get_builds(ids=[holder["id"]])["builds"][0]
        if build.get("buildComplete"):
            break
        assert time.monotonic() < deadline, f"build still {build.get('currentPhase')!r}"
        time.sleep(2)
    phases = [(p.get("phaseType"), p.get("phaseStatus")) for p in build.get("phases", [])]
    assert build["buildStatus"] == "SUCCEEDED", (
        f"build ended {build['buildStatus']!r}; phases {phases!r}"
    )
    assert build["encryptionKey"] == alias_arn, (
        f"the build should carry the project's key, got {build['encryptionKey']!r}"
    )

    head = s3.head_object(Bucket=bucket, Key="out/sealed.txt")
    sealed_with = (head.get("ServerSideEncryption"), head.get("SSEKMSKeyId"))
    assert sealed_with == ("aws:kms", key["Arn"]), (
        f"the artifact should be SSE-KMS under the aliased key; got {sealed_with!r}"
    )
    body = s3.get_object(Bucket=bucket, Key="out/sealed.txt")["Body"].read().decode()
    assert body == token, f"artifact holds {body!r}, expected {token!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
