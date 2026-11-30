"""put-bucket-tagging-with-an-empty-tag-set-clears-the-bucket-tags."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-bucket-tagging-with-an-empty-tag-set-clears-the-bucket-tags"
GROUP = "tagging"
SERVICES = ["s3"]

_NO_TAGS = ("NoSuchTagSet", "The TagSet does not exist")


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected S3 to refuse the read, but it answered {answer!r}")


def _remove_bucket(s3, bucket: str) -> None:
    """Delete the (empty) bucket; NoSuchBucket means it is already gone."""
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _tag_map(s3, bucket: str) -> dict:
    return {t["Key"]: t["Value"] for t in s3.get_bucket_tagging(Bucket=bucket)["TagSet"]}


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """PutBucketTagging with an empty TagSet is accepted and replaces the bucket's tags with none,
    so GetBucketTagging then answers NoSuchTagSet, and a later non-empty TagSet applies again.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutBucketTagging.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-emptytags-")
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(lambda: _remove_bucket(s3, bucket))

    fresh = _refusal(lambda: s3.get_bucket_tagging(Bucket=bucket))
    assert fresh == _NO_TAGS, f"a bucket never tagged read {fresh!r}, expected {_NO_TAGS!r}"

    first = {"team": "ledger", "tier": "gold"}
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": k, "Value": v} for k, v in first.items()]})
    assert _tag_map(s3, bucket) == first, f"the two-tag set read back {_tag_map(s3, bucket)!r}"

    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": []})
    cleared = _refusal(lambda: s3.get_bucket_tagging(Bucket=bucket))
    assert cleared == _NO_TAGS, (
        f"after an empty TagSet the bucket's tags read {cleared!r}, expected {_NO_TAGS!r}")

    again = {"team": "audit"}
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "team", "Value": "audit"}]})
    assert _tag_map(s3, bucket) == again, (
        f"a TagSet written after the empty one read back {_tag_map(s3, bucket)!r}, expected {again!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
