"""put-object-tagging-value-over-256-unicode-characters-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-object-tagging-value-over-256-unicode-characters-rejected"
GROUP = "object-tagging"
SERVICES = ["s3"]

# A two-byte UTF-8 character: the limit counts characters, so 256 of them is 512 bytes and legal.
_CHAR = "é"
_LIMIT = 256


def _refusal(fn):
    """(Error.Code, Error.Message) of the ClientError ``fn`` raises; a success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused but succeeded: {answer!r}")


def _teardown(undo, *not_found):
    """Run ``undo``; only the named not-found codes mean the resource is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """PutObjectTagging accepts a tag value of exactly 256 Unicode characters, refuses 257 with
    InvalidTag, and the refused write leaves the object's stored tag set unchanged.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-tagging.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-tagval-")
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))

    key = "catalog/entry.txt"
    s3.put_object(Bucket=bucket, Key=key, Body=b"entry")
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=key), "NoSuchKey"))

    at_limit = _CHAR * _LIMIT
    s3.put_object_tagging(Bucket=bucket, Key=key,
                          Tagging={"TagSet": [{"Key": "note", "Value": at_limit}]})
    stored = s3.get_object_tagging(Bucket=bucket, Key=key)["TagSet"]
    assert stored == [{"Key": "note", "Value": at_limit}], (
        f"a {_LIMIT}-character value read back as {[(t['Key'], len(t['Value'])) for t in stored]!r}"
    )

    over = _CHAR * (_LIMIT + 1)
    got = _refusal(lambda: s3.put_object_tagging(
        Bucket=bucket, Key=key,
        Tagging={"TagSet": [{"Key": "note", "Value": over}, {"Key": "extra", "Value": "x"}]}))
    assert got == ("InvalidTag", "The TagValue you have provided is invalid"), (
        f"a {_LIMIT + 1}-character tag value was answered {got!r}"
    )

    after = s3.get_object_tagging(Bucket=bucket, Key=key)["TagSet"]
    assert after == [{"Key": "note", "Value": at_limit}], (
        f"the refused write changed the tag set to "
        f"{[(t['Key'], len(t['Value'])) for t in after]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
