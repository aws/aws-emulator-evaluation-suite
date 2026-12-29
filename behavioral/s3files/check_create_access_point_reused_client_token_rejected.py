"""create-access-point-reused-client-token-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-access-point-reused-client-token-rejected"
GROUP = "idempotency"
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
    bucket = ctx.unique_name("sim2real-s3f-ap-").lower()
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda: _empty_and_drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})

    role_name = ctx.unique_name("sim2real-s3f-ap-")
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


def _refusal(fn, adopt):
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success is adopted for cleanup and fails."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    adopt(result)
    raise AssertionError(f"expected the create to be refused, but it succeeded: {result!r}")


def _listed_ids(s3files, fs_id):
    pages = s3files.get_paginator("list_access_points").paginate(fileSystemId=fs_id)
    return sorted(a["accessPointId"] for page in pages for a in page["accessPoints"])


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateAccessPoint repeated with an already-used clientToken, even with identical parameters, is
    refused with ConflictException naming the first access point, and no second access point exists.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_S3Files_CreateAccessPoint.html
    """
    s3files = ctx.client("s3files")
    fs_id = _file_system(ctx)
    token = ctx.unique_name("sim2real-ap-token-")
    request = {
        "fileSystemId": fs_id,
        "clientToken": token,
        "posixUser": {"uid": 1001, "gid": 1001},
        "rootDirectory": {"path": "/retry-safe"},
        "tags": [_TAG],
    }

    def adopt(result):
        ctx.on_cleanup(_teardown(lambda a=result["accessPointId"]: _gone_access_point(s3files, a),
                                 "ResourceNotFoundException"))

    first = s3files.create_access_point(**request)
    ap_id = first["accessPointId"]
    ctx.on_cleanup(_teardown(lambda: _gone_access_point(s3files, ap_id), "ResourceNotFoundException"))
    assert re.fullmatch(r"fsap-[0-9a-f]{17,40}", ap_id), f"accessPointId has an unexpected shape: {ap_id!r}"
    assert first["clientToken"] == token, f"first create echoed clientToken {first['clientToken']!r}"
    _wait_for(lambda: s3files.get_access_point(accessPointId=ap_id)["status"],
              lambda s: s == "available", "first access point terminal status", budget_s=180, ctx=ctx)

    expected = ("ConflictException", f"Access Point '{ap_id}' already exists with this clientToken.")
    identical = _refusal(lambda: s3files.create_access_point(**request), adopt)
    assert identical == expected, f"identical replay answered {identical!r}, expected {expected!r}"

    changed = dict(request, posixUser={"uid": 2002, "gid": 2002})
    different = _refusal(lambda: s3files.create_access_point(**changed), adopt)
    assert different == expected, f"replay with other parameters answered {different!r}, expected {expected!r}"

    listed = _wait_for(lambda: _listed_ids(s3files, fs_id), lambda ids: ap_id in ids,
                       "the first access point listed", budget_s=120, ctx=ctx)
    assert listed == [ap_id], f"after the refused replays the file system lists {listed!r}, expected only the first"
    kept = s3files.get_access_point(accessPointId=ap_id)
    assert kept["posixUser"]["uid"] == 1001, f"the refused replay changed posixUser to {kept['posixUser']!r}"

    # Control: the identical request under a fresh token is accepted, so only the token was refused.
    fresh_token = ctx.unique_name("sim2real-ap-token-")
    fresh = s3files.create_access_point(**dict(request, clientToken=fresh_token))
    fresh_id = fresh["accessPointId"]
    ctx.on_cleanup(_teardown(lambda: _gone_access_point(s3files, fresh_id), "ResourceNotFoundException"))
    assert re.fullmatch(r"fsap-[0-9a-f]{17,40}", fresh_id) and fresh_id != ap_id, (
        f"the fresh-token create returned {fresh_id!r}, expected a new access point id")
    _wait_for(lambda: s3files.get_access_point(accessPointId=fresh_id)["status"],
              lambda s: s == "available", "second access point terminal status", budget_s=180, ctx=ctx)
    both = _wait_for(lambda: _listed_ids(s3files, fs_id), lambda ids: fresh_id in ids,
                     "the second access point listed", budget_s=120, ctx=ctx)
    assert both == sorted([ap_id, fresh_id]), f"the file system lists {both!r}, expected exactly the two creates"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
