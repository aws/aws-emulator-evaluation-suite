"""list-file-systems-item-agrees-with-get-file-system."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-file-systems-item-agrees-with-get-file-system"
GROUP = "relation"
SERVICES = ["s3files"]

_TAG = {"key": "sim2real", "value": CHECK}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(read, done, what, *, budget_s, ctx=None):
    """Read until ``done(value)`` holds; raise naming the last value when the budget runs out.

    Given ``ctx``, the wait also ends inside the check's remaining time.
    """
    left = ctx.time_left() if ctx is not None else None
    if left is not None:
        budget_s = max(5.0, min(budget_s, left - 60.0))
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _empty_and_drop_bucket(s3, name):
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=name):
        doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                  for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if doomed:
            s3.delete_objects(Bucket=name, Delete={"Objects": doomed})
    s3.delete_bucket(Bucket=name)


def _gone_file_system(s3files, fs_id):
    """Delete the file system and read until it is gone, so its role and bucket outlive it."""
    s3files.delete_file_system(fileSystemId=fs_id)

    def absent():
        try:
            s3files.get_file_system(fileSystemId=fs_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        return False

    _wait_for(absent, bool, f"file system {fs_id} deleted", budget_s=300)


def _file_system(ctx, fs_tags):
    """A versioned bucket, a role S3 Files may assume for it, and an available file system on both."""
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    s3files = ctx.client("s3files")
    bucket = ctx.unique_name("sim2real-s3f-ls-").lower()
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda: _empty_and_drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})

    role_name = ctx.unique_name("sim2real-s3f-ls-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "elasticfilesystem.amazonaws.com"},
        "Action": "sts:AssumeRole", "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }]}
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    partition = role_arn.split(":")[1]
    bucket_arn = f"arn:{partition}:s3:::{bucket}"
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["s3:ListBucket", "s3:ListBucketVersions", "s3:GetObject*", "s3:PutObject*",
                   "s3:DeleteObject*", "s3:AbortMultipartUpload"],
        "Resource": [bucket_arn, f"{bucket_arn}/*"],
    }]}
    iam.put_role_policy(RoleName=role_name, PolicyName="bucket-sync", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="bucket-sync"), "NoSuchEntity"))

    created = None
    for attempt in range(8):
        try:
            created = s3files.create_file_system(bucket=bucket_arn, roleArn=role_arn, tags=fs_tags)
            break
        except ClientError as exc:
            # A new role is refused until it is visible to the service.
            if exc.response["Error"]["Code"] not in ("ResourceNotFoundException", "ValidationException") \
                    or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    fs_id = created["fileSystemId"]
    ctx.on_cleanup(_teardown(lambda: _gone_file_system(s3files, fs_id), "ResourceNotFoundException"))
    assert re.fullmatch(r"fs-[0-9a-f]{17,40}", fs_id), f"fileSystemId has an unexpected shape: {fs_id!r}"
    _wait_for(lambda: s3files.get_file_system(fileSystemId=fs_id)["status"],
              lambda s: s == "available", "file system terminal status", budget_s=600, ctx=ctx)
    return fs_id, bucket_arn, role_arn


_FIELDS = ("bucket", "creationTime", "fileSystemArn", "fileSystemId", "name", "ownerId", "roleArn",
           "status", "statusMessage")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """For one file system, its ListFileSystems item and GetFileSystem agree on every field the list
    item carries, and the name both report is the file system's Name tag.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_S3Files_ListFileSystems.html
    """
    s3files = ctx.client("s3files")
    label = ctx.unique_name("sim2real-s3f-named-")
    fs_id, bucket_arn, role_arn = _file_system(ctx, [_TAG, {"key": "Name", "value": label}])

    def own_item():
        pages = s3files.get_paginator("list_file_systems").paginate(bucket=bucket_arn)
        hits = [f for page in pages for f in page["fileSystems"] if f["fileSystemId"] == fs_id]
        return hits[0] if len(hits) == 1 and hits[0]["status"] == "available" else None

    item = _wait_for(own_item, bool, "the file system listed as available", budget_s=120, ctx=ctx)
    got = s3files.get_file_system(fileSystemId=fs_id)
    for field in _FIELDS:
        assert item.get(field) == got.get(field), (
            f"{field}: the list item has {item.get(field)!r}, GetFileSystem has {got.get(field)!r}")
    assert item["name"] == label, f"name reads {item['name']!r}, expected the Name tag {label!r}"
    assert item["bucket"] == bucket_arn, f"bucket reads {item['bucket']!r}, expected {bucket_arn!r}"
    assert item["roleArn"] == role_arn, f"roleArn reads {item['roleArn']!r}, expected {role_arn!r}"
    assert item["ownerId"] == ctx.account, "ownerId is not the calling account"
    partition = role_arn.split(":")[1]
    arn_shape = rf"arn:{partition}:s3files:{re.escape(ctx.region)}:{ctx.account}:file-system/{fs_id}"
    assert re.fullmatch(arn_shape, item["fileSystemArn"]), f"fileSystemArn has an unexpected shape: {item['fileSystemArn']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
