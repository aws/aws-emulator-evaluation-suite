"""put-bucket-tagging-existing-key-takes-the-new-value."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-bucket-tagging-existing-key-takes-the-new-value"
GROUP = "bucket-tagging"
SERVICES = ["s3"]


def _time_left(ctx) -> float:
    """Seconds left in the check's budget, or a default outside a runner's budget."""
    left = ctx.time_left()
    return 360.0 if left is None else left


def _remove_bucket(s3, bucket: str) -> None:
    """Delete the empty ``bucket``; only NoSuchBucket means it is already gone."""
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _tag_map(s3, bucket: str) -> dict:
    """The bucket's tags as a key to value map; a repeated key raises."""
    pairs = s3.get_bucket_tagging(Bucket=bucket)["TagSet"]
    keys = [p["Key"] for p in pairs]
    assert len(keys) == len(set(keys)), f"GetBucketTagging listed a key twice: {sorted(keys)!r}"
    return {p["Key"]: p["Value"] for p in pairs}


def _until_tags(ctx, s3, bucket: str, want: dict) -> dict:
    """Read the bucket's tags until they equal ``want``; a write may take a moment to show."""
    deadline = time.monotonic() + max(15.0, min(90.0, _time_left(ctx) - 30.0))
    while True:
        seen = _tag_map(s3, bucket)
        if seen == want:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"bucket tags settled at {seen!r}, expected {want!r}")
        time.sleep(1.0)


def _put(s3, bucket: str, mapping: dict) -> None:
    s3.put_bucket_tagging(
        Bucket=bucket,
        Tagging={"TagSet": [{"Key": k, "Value": v} for k, v in mapping.items()]},
    )


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Tagging a bucket with a key it already carries replaces that key's value rather than adding a
    second entry, and each PutBucketTagging sets the whole tag set, so an omitted key is dropped.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/CostAllocTagging.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-tagset-")
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":  # us-east-1 refuses an explicit LocationConstraint
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda b=bucket: _remove_bucket(s3, b))

    first = {"sim2real": CHECK, "stage": "draft", "costcentre": "ledger-7"}
    _put(s3, bucket, first)
    _until_tags(ctx, s3, bucket, first)

    # The same key with a new value: one entry, the new value, the other keys as they were.
    second = {"sim2real": CHECK, "stage": "published", "costcentre": "ledger-7"}
    _put(s3, bucket, second)
    seen = _until_tags(ctx, s3, bucket, second)
    assert seen["stage"] == "published", f"key 'stage' reads {seen['stage']!r}, not 'published'"
    assert len(seen) == 3, f"expected 3 tags after overwriting one value, got {seen!r}"

    # A set that omits a key removes it: the write replaces the set, it does not merge into it.
    third = {"sim2real": CHECK, "stage": "archived"}
    _put(s3, bucket, third)
    seen = _until_tags(ctx, s3, bucket, third)
    assert "costcentre" not in seen, f"an omitted key survived the replacing write: {seen!r}"
    assert seen["stage"] == "archived", f"key 'stage' reads {seen['stage']!r}, not 'archived'"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
