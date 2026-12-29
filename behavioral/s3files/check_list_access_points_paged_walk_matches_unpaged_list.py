"""list-access-points-paged-walk-matches-unpaged-list."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-access-points-paged-walk-matches-unpaged-list"
GROUP = "pagination"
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


def _file_system(ctx):
    """A versioned bucket, a role S3 Files may assume for it, and an available file system on both."""
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    s3files = ctx.client("s3files")
    bucket = ctx.unique_name("sim2real-s3f-app-").lower()
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda: _empty_and_drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})

    role_name = ctx.unique_name("sim2real-s3f-app-")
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
            created = s3files.create_file_system(bucket=bucket_arn, roleArn=role_arn, tags=[_TAG])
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
    return fs_id


def _gone_access_point(s3files, ap_id):
    s3files.delete_access_point(accessPointId=ap_id)

    def absent():
        try:
            s3files.get_access_point(accessPointId=ap_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        return False

    _wait_for(absent, bool, f"access point {ap_id} deleted", budget_s=180)


def _refusal(fn):
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success fails naming it."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the list to be refused, but it succeeded: {result!r}")


@tags("axis:happy-path", "cap:c2", "concern:representation", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListAccessPoints walked one item per page yields every access point of the file system exactly
    once, the same set the unpaged list returns, and a nextToken the service never issued is refused.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_S3Files_ListAccessPoints.html
    """
    s3files = ctx.client("s3files")
    fs_id = _file_system(ctx)
    made = []
    for n in range(3):
        ap = s3files.create_access_point(
            fileSystemId=fs_id, rootDirectory={"path": f"/pager-{n}"},
            posixUser={"uid": 1100 + n, "gid": 1100 + n}, tags=[_TAG])
        ap_id = ap["accessPointId"]
        ctx.on_cleanup(_teardown(lambda a=ap_id: _gone_access_point(s3files, a), "ResourceNotFoundException"))
        assert re.fullmatch(r"fsap-[0-9a-f]{17,40}", ap_id), f"accessPointId has an unexpected shape: {ap_id!r}"
        made.append(ap_id)
    for ap_id in made:
        _wait_for(lambda a=ap_id: s3files.get_access_point(accessPointId=a)["status"],
                  lambda s: s == "available", f"access point {ap_id} terminal status", budget_s=180, ctx=ctx)

    unpaged = _wait_for(
        lambda: [a["accessPointId"] for a in s3files.list_access_points(fileSystemId=fs_id)["accessPoints"]],
        lambda ids: set(made) <= set(ids), "all three access points listed", budget_s=120, ctx=ctx)
    assert sorted(unpaged) == sorted(made), f"the unpaged list holds {unpaged!r}, expected exactly {sorted(made)!r}"

    walked, pages, token = [], 0, None
    while True:
        kwargs = {"fileSystemId": fs_id, "maxResults": 1}
        if token:
            kwargs["nextToken"] = token
        page = s3files.list_access_points(**kwargs)
        pages += 1
        items = page["accessPoints"]
        assert len(items) <= 1, f"a page of maxResults=1 held {len(items)} items"
        assert all(a["fileSystemId"] == fs_id for a in items), f"a page listed another file system's item: {items!r}"
        walked.extend(a["accessPointId"] for a in items)
        token = page.get("nextToken")
        if not token or pages > len(made) + 2:
            break
    assert not token, f"the walk still had a nextToken after {pages} pages for {len(made)} items"
    assert len(walked) == len(set(walked)), f"the paged walk returned an item twice: {walked!r}"
    assert sorted(walked) == sorted(unpaged), f"the paged walk returned {walked!r}, the unpaged list {unpaged!r}"

    forged = _refusal(lambda: s3files.list_access_points(
        fileSystemId=fs_id, maxResults=1, nextToken="sim2real-never-issued-token"))
    assert forged == ("ValidationException", "The provided pagination token is invalid."), (
        f"an unissued nextToken answered {forged!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
