"""deleted-bucket-recreated-under-its-name-keeps-none-of-its-configuration."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-bucket-recreated-under-its-name-keeps-none-of-its-configuration"
GROUP = "bucket-lifecycle"
SERVICES = ["s3"]

_KEY = "ledger/entry.txt"


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _refusal(fn):
    """(Code, Message) of the ClientError ``fn`` raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but succeeded: {answer!r}")


def _empty(s3, bucket: str) -> None:
    """Delete every object version and delete marker in ``bucket``."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for entry in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=entry["Key"], VersionId=entry["VersionId"])


def _drop_bucket(s3, bucket: str) -> None:
    """Empty and delete ``bucket``; only NoSuchBucket counts as already gone."""
    try:
        _empty(s3, bucket)
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _create(ctx, s3, bucket: str) -> None:
    params = {"Bucket": bucket}
    # us-east-1 is the one Region that takes no LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)


def _head_code(s3, bucket: str) -> str:
    try:
        s3.head_bucket(Bucket=bucket)
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "200"


def _wait_s(ctx, cap: float) -> float:
    return max(20.0, min(cap, _time_left(ctx) - 60.0))


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """A deleted bucket answers HeadBucket 404 and refuses ListObjectVersions and PutBucketTagging
    with NoSuchBucket, and a bucket created again under the same name starts with no tags, lifecycle
    rules, versioning or object versions of the old one.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/delete-bucket.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-rcb-")
    _create(ctx, s3, bucket)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))

    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    s3.put_bucket_lifecycle_configuration(
        Bucket=bucket,
        LifecycleConfiguration={
            "Rules": [{"ID": "age-out", "Status": "Enabled", "Filter": {}, "Expiration": {"Days": 90}}]
        },
    )
    deadline = time.monotonic() + _wait_s(ctx, 60.0)
    while True:
        try:
            rules = [r["ID"] for r in s3.get_bucket_lifecycle_configuration(Bucket=bucket)["Rules"]]
        except ClientError as exc:
            rules = [exc.response["Error"]["Code"]]
        if rules == ["age-out"] or time.monotonic() > deadline:
            break
        time.sleep(1.0)
    assert rules == ["age-out"], f"the original bucket should hold its lifecycle rule; read {rules!r}"
    deadline = time.monotonic() + _wait_s(ctx, 60.0)
    while True:
        try:
            tagged = {t["Key"]: t["Value"] for t in s3.get_bucket_tagging(Bucket=bucket)["TagSet"]}
        except ClientError as exc:
            tagged = {"<error>": exc.response["Error"]["Code"]}
        if tagged == {"sim2real": CHECK} or time.monotonic() > deadline:
            break
        time.sleep(1.0)
    assert tagged == {"sim2real": CHECK}, f"the original bucket should hold its tag; read {tagged!r}"
    first = s3.put_object(Bucket=bucket, Key=_KEY, Body=b"first entry")["VersionId"]
    second = s3.put_object(Bucket=bucket, Key=_KEY, Body=b"second entry")["VersionId"]
    assert first != second, f"two writes under versioning should make two versions; got {first!r} twice"
    body = s3.get_object(Bucket=bucket, Key=_KEY, VersionId=first)["Body"].read()
    assert body == b"first entry", f"the first version should read back its bytes; got {body!r}"

    _empty(s3, bucket)
    s3.delete_bucket(Bucket=bucket)

    deadline = time.monotonic() + _wait_s(ctx, 120.0)
    while True:
        head = _head_code(s3, bucket)
        if head == "404" or time.monotonic() > deadline:
            break
        time.sleep(2.0)
    assert head == "404", f"HeadBucket on the deleted bucket should answer 404; answered {head!r}"
    gone = ("NoSuchBucket", "The specified bucket does not exist")
    deadline = time.monotonic() + _wait_s(ctx, 120.0)
    while True:
        read = _refusal(lambda: s3.list_object_versions(Bucket=bucket))
        if read == gone or time.monotonic() > deadline:
            break
        time.sleep(2.0)
    assert read == gone, f"ListObjectVersions on the deleted bucket should be refused with {gone!r}; got {read!r}"
    retag = _refusal(
        lambda: s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    )
    assert retag == gone, f"PutBucketTagging on the deleted bucket should be refused with {gone!r}; got {retag!r}"

    # The name is released asynchronously; OperationAborted is the documented in-progress answer.
    deadline = time.monotonic() + _wait_s(ctx, 180.0)
    for attempt in range(10):
        try:
            _create(ctx, s3, bucket)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "OperationAborted" or time.monotonic() > deadline:
                raise
            time.sleep(min(2.0 * 2**attempt, 30.0))
    else:
        raise AssertionError("the deleted bucket's name was not released after 10 create attempts")
    tag_read = _refusal(lambda: s3.get_bucket_tagging(Bucket=bucket))
    assert tag_read == ("NoSuchTagSet", "The TagSet does not exist"), (
        f"the recreated bucket should carry none of the old tags; GetBucketTagging gave {tag_read!r}"
    )
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    listing = s3.list_object_versions(Bucket=bucket)
    left = [(v["Key"], v["VersionId"]) for v in listing.get("Versions", []) + listing.get("DeleteMarkers", [])]
    assert left == [], f"the recreated bucket should hold no versions of the old data; it lists {left!r}"
    old = _refusal(lambda: s3.get_object(Bucket=bucket, Key=_KEY))
    assert old == ("NoSuchKey", "The specified key does not exist."), (
        f"the old key should not be readable from the recreated bucket; got {old!r}"
    )
    lifecycle = _refusal(lambda: s3.get_bucket_lifecycle_configuration(Bucket=bucket))
    assert lifecycle == ("NoSuchLifecycleConfiguration", "The lifecycle configuration does not exist"), (
        f"the recreated bucket should carry no lifecycle rules; got {lifecycle!r}"
    )
    status = s3.get_bucket_versioning(Bucket=bucket).get("Status")
    assert status is None, f"the recreated bucket should start unversioned; Status is {status!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
