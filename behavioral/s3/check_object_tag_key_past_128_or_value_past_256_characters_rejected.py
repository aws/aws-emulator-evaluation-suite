"""object-tag-key-past-128-or-value-past-256-characters-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "object-tag-key-past-128-or-value-past-256-characters-rejected"
GROUP = "object-tagging"
SERVICES = ["s3"]

_KEY_TOO_LONG = ("InvalidTag", "The TagKey you have provided is invalid")
_VALUE_TOO_LONG = ("InvalidTag", "The TagValue you have provided is invalid")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _tag_set(s3, bucket: str, key: str) -> dict:
    return {t["Key"]: t["Value"] for t in s3.get_object_tagging(Bucket=bucket, Key=key)["TagSet"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutObjectTagging accepts a 128-character key with a 256-character value, refuses one more
    character in either with InvalidTag, and the object keeps its stored tag set.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/tagging-managing.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-taglen-")
    params = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )
    key = "tagged.txt"
    s3.put_object(Bucket=bucket, Key=key, Body=b"tag limits")
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=key), "NoSuchBucket"))

    at_limit = {"k" * 128: "v" * 256}
    s3.put_object_tagging(
        Bucket=bucket,
        Key=key,
        Tagging={"TagSet": [{"Key": k, "Value": v} for k, v in at_limit.items()]},
    )
    stored = _tag_set(s3, bucket, key)
    assert stored == at_limit, (
        f"after tagging at the limits the object holds keys of lengths "
        f"{sorted(len(k) for k in stored)} and values of {sorted(len(v) for v in stored.values())}"
    )

    long_key = _refusal(
        lambda: s3.put_object_tagging(
            Bucket=bucket, Key=key, Tagging={"TagSet": [{"Key": "k" * 129, "Value": "v"}]}
        )
    )
    assert long_key == _KEY_TOO_LONG, f"a 129-character tag key answered {long_key!r}"
    after_key = _tag_set(s3, bucket, key)
    assert after_key == at_limit, (
        f"the refused key changed the tag set to keys of lengths {sorted(len(k) for k in after_key)}"
    )

    long_value = _refusal(
        lambda: s3.put_object_tagging(
            Bucket=bucket, Key=key, Tagging={"TagSet": [{"Key": "k", "Value": "v" * 257}]}
        )
    )
    assert long_value == _VALUE_TOO_LONG, f"a 257-character tag value answered {long_value!r}"
    after_value = _tag_set(s3, bucket, key)
    assert after_value == at_limit, (
        f"the refused value changed the tag set to keys of lengths "
        f"{sorted(len(k) for k in after_value)}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
