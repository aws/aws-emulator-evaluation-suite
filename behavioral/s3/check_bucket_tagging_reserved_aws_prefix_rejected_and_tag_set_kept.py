"""bucket-tagging-reserved-aws-prefix-rejected-and-tag-set-kept."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bucket-tagging-reserved-aws-prefix-rejected-and-tag-set-kept"
GROUP = "bucket-tagging"
SERVICES = ["s3"]

# A lowercase aws: key reads as an attempt on a system tag; any other casing of the prefix is
# refused as a user tag, with its own wording.
_REFUSED = {
    "aws:owner": "System tags cannot be added/updated by requester",
    "AWS:owner": (
        'Invalid Tag. Tags cannot start with "aws:"(case insensitive) unless they are System Tags '
        'that start with "aws:"(case sensitive)'
    ),
}


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _refusal(fn):
    """(Code, Message) of the ClientError ``fn`` raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but succeeded: {answer!r}")


def _drop_bucket(s3, bucket: str) -> None:
    """Empty and delete ``bucket``; only NoSuchBucket counts as already gone."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _tag_set(s3, bucket: str) -> dict:
    return {t["Key"]: t["Value"] for t in s3.get_bucket_tagging(Bucket=bucket)["TagSet"]}


def _await_tag_set(ctx, s3, bucket: str, want: dict) -> dict:
    """Poll GetBucketTagging until it reads exactly ``want``; fail quoting the last read."""
    deadline = time.monotonic() + max(20.0, min(90.0, _time_left(ctx) - 60.0))
    while True:
        try:
            seen = _tag_set(s3, bucket)
        except ClientError as exc:
            seen = {"<error>": exc.response["Error"]["Code"]}
        if seen == want or time.monotonic() > deadline:
            return seen
        time.sleep(1.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutBucketTagging refuses a set holding an aws:-prefixed key, in either letter case, with
    InvalidTag, and leaves the bucket's stored tag set exactly as it was; an awsOwner key is legal.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/CostAllocTagging.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-btag-")
    params = {"Bucket": bucket}
    # us-east-1 is the one Region that takes no LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))

    original = {"sim2real": CHECK, "team": "storage"}
    s3.put_bucket_tagging(
        Bucket=bucket,
        Tagging={"TagSet": [{"Key": k, "Value": v} for k, v in original.items()]},
    )
    stored = _await_tag_set(ctx, s3, bucket, original)
    assert stored == original, f"the control tag set should read back {original!r}, got {stored!r}"

    for reserved, message in _REFUSED.items():
        attempt = [{"Key": "sim2real", "Value": CHECK}, {"Key": reserved, "Value": "storage"}]
        got = _refusal(lambda ts=attempt: s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": ts}))
        assert got == ("InvalidTag", message), (
            f"a tag set with key {reserved!r} should be refused with ('InvalidTag', {message!r}); "
            f"got {got!r}"
        )
        after = _tag_set(s3, bucket)
        assert after == original, (
            f"the refused set with {reserved!r} must not replace the stored tags; "
            f"expected {original!r}, read {after!r}"
        )

    neighbour = {"sim2real": CHECK, "awsOwner": "storage"}
    s3.put_bucket_tagging(
        Bucket=bucket,
        Tagging={"TagSet": [{"Key": k, "Value": v} for k, v in neighbour.items()]},
    )
    replaced = _await_tag_set(ctx, s3, bucket, neighbour)
    assert replaced == neighbour, (
        f"the same set with the colon dropped from the key is legal and should replace the tags; "
        f"expected {neighbour!r}, read {replaced!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
