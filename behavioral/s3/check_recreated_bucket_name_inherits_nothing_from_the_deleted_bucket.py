"""recreated-bucket-name-inherits-nothing-from-the-deleted-bucket."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "recreated-bucket-name-inherits-nothing-from-the-deleted-bucket"
GROUP = "bucket-lifecycle"
SERVICES = ["s3"]

_KEY = "ledger/entry.txt"


def _location(ctx) -> dict:
    """CreateBucket arguments for the run's Region; us-east-1 takes no LocationConstraint."""
    if ctx.region == "us-east-1":
        return {}
    return {"CreateBucketConfiguration": {"LocationConstraint": ctx.region}}


def _drop_bucket(s3, bucket: str) -> None:
    """Delete every version and delete marker, then the bucket; a bucket already gone is fine."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or []):
                s3.delete_object(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _refusal(fn) -> tuple:
    """(Code, Message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _head_status(s3, bucket: str) -> int:
    try:
        return s3.head_bucket(Bucket=bucket)["ResponseMetadata"]["HTTPStatusCode"]
    except ClientError as exc:
        return exc.response["ResponseMetadata"]["HTTPStatusCode"]


def _poll(fn, until, ctx, what: str, *, cap_s: float = 120.0):
    """Read ``fn()`` until ``until(value)`` holds; raise naming ``what`` when the time runs out."""
    deadline = time.monotonic() + min(cap_s, max(ctx.time_left() - 60.0, 15.0))
    while True:
        value = fn()
        if until(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: last read {value!r}")
        time.sleep(2.0)


def _recreate(ctx, s3, bucket: str) -> None:
    """Create ``bucket`` again; a just-deleted name may answer OperationAborted for a while."""
    deadline = time.monotonic() + min(300.0, max(ctx.time_left() - 90.0, 20.0))
    delay = 2.0
    for _ in range(10):
        try:
            s3.create_bucket(Bucket=bucket, **_location(ctx))
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "OperationAborted" or time.monotonic() > deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)
    raise AssertionError("re-creating the deleted name kept answering OperationAborted")


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "concern:representation", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A deleted bucket cannot be undone: re-creating its name yields a new, empty bucket with
    none of the old versions, versioning, tags, policy, CORS or ownership setting.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/GetStartedWithS3.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-recreate-")

    s3.create_bucket(Bucket=bucket, **_location(ctx))
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))

    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [
        {"Key": "sim2real", "Value": CHECK}, {"Key": "tier", "Value": "ledger"}]})
    s3.put_bucket_ownership_controls(
        Bucket=bucket, OwnershipControls={"Rules": [{"ObjectOwnership": "ObjectWriter"}]})
    s3.put_bucket_cors(Bucket=bucket, CORSConfiguration={"CORSRules": [
        {"AllowedMethods": ["GET"], "AllowedOrigins": ["https://example.com"]}]})
    policy = {"Version": "2012-10-17", "Statement": [{
        "Sid": "OwnAccountRead", "Effect": "Allow",
        "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/*"}]}
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(policy))
    first = s3.put_object(Bucket=bucket, Key=_KEY, Body=b"first entry")["VersionId"]
    second = s3.put_object(Bucket=bucket, Key=_KEY, Body=b"second entry")["VersionId"]
    assert first != second, f"two writes to a versioned key shared one VersionId {first!r}"

    # The old incarnation really carries the state the new one must not inherit.
    listed = s3.list_object_versions(Bucket=bucket, Prefix=_KEY).get("Versions") or []
    assert {v["VersionId"] for v in listed} == {first, second}, (
        f"the versioned bucket listed {[v['VersionId'] for v in listed]!r}, expected both writes")
    assert s3.get_bucket_versioning(Bucket=bucket).get("Status") == "Enabled", (
        "versioning did not read back Enabled on the original bucket")
    old_tags = {t["Key"]: t["Value"] for t in s3.get_bucket_tagging(Bucket=bucket)["TagSet"]}
    assert old_tags.get("tier") == "ledger", f"original bucket tags read back {old_tags!r}"
    old_owner = s3.get_bucket_ownership_controls(Bucket=bucket)["OwnershipControls"]["Rules"]
    assert old_owner == [{"ObjectOwnership": "ObjectWriter"}], f"ownership read back {old_owner!r}"
    old_policy = json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])
    old_sids = [s.get("Sid") for s in old_policy.get("Statement", [])]
    assert old_sids == ["OwnAccountRead"], f"original bucket policy statements read back {old_sids!r}"
    old_cors = s3.get_bucket_cors(Bucket=bucket)["CORSRules"]
    old_cors_view = [(r.get("AllowedMethods"), r.get("AllowedOrigins")) for r in old_cors]
    assert old_cors_view == [(["GET"], ["https://example.com"])], (
        f"original bucket CORS rules read back {old_cors_view!r}")

    _drop_bucket(s3, bucket)
    gone = _poll(lambda: _head_status(s3, bucket), lambda st: st == 404, ctx,
                 "HeadBucket on the deleted bucket never answered 404")
    assert gone == 404, f"HeadBucket on the deleted bucket answered {gone!r}"

    _recreate(ctx, s3, bucket)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    _poll(lambda: _head_status(s3, bucket), lambda st: st == 200, ctx,
          "HeadBucket on the re-created bucket never answered 200")

    page = s3.list_object_versions(Bucket=bucket)
    leftover = [v["VersionId"] for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
    assert leftover == [], f"the re-created bucket lists versions of the deleted one: {leftover!r}"
    got = _refusal(lambda: s3.get_object(Bucket=bucket, Key=_KEY))
    assert got == ("NoSuchKey", "The specified key does not exist."), (
        f"reading the old key from the re-created bucket gave {got!r}")
    versioning = s3.get_bucket_versioning(Bucket=bucket)
    assert "Status" not in versioning, (
        f"the re-created bucket inherited versioning status {versioning.get('Status')!r}")
    got = _refusal(lambda: s3.get_bucket_tagging(Bucket=bucket))
    assert got == ("NoSuchTagSet", "The TagSet does not exist"), (
        f"GetBucketTagging on the re-created bucket gave {got!r}")
    got = _refusal(lambda: s3.get_bucket_policy(Bucket=bucket))
    assert got == ("NoSuchBucketPolicy", "The bucket policy does not exist"), (
        f"GetBucketPolicy on the re-created bucket gave {got!r}")
    got = _refusal(lambda: s3.get_bucket_cors(Bucket=bucket))
    assert got == ("NoSuchCORSConfiguration", "The CORS configuration does not exist"), (
        f"GetBucketCors on the re-created bucket gave {got!r}")
    owner = s3.get_bucket_ownership_controls(Bucket=bucket)["OwnershipControls"]["Rules"]
    assert owner == [{"ObjectOwnership": "BucketOwnerEnforced"}], (
        f"the re-created bucket's ownership is {owner!r}, expected the default BucketOwnerEnforced")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
