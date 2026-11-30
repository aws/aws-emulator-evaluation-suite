"""put-object-tagging-header-past-the-tag-length-limits-rejected-and-stores-no-object."""
from __future__ import annotations

from urllib.parse import urlencode

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-object-tagging-header-past-the-tag-length-limits-rejected-and-stores-no-object"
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


def _head_status(s3, bucket: str, key: str) -> int:
    """HeadObject's HTTP status, success or not."""
    try:
        return s3.head_object(Bucket=bucket, Key=key)["ResponseMetadata"]["HTTPStatusCode"]
    except ClientError as exc:
        return exc.response["ResponseMetadata"]["HTTPStatusCode"]


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A PutObject whose x-amz-tagging header carries a 129-character key or a 257-character value
    is refused InvalidTag and stores no object; the same upload at 128 and 256 stores body and tag.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/tagging-managing.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-taghdr-")
    params = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )

    for key in ("long-key.txt", "long-value.txt", "at-limit.txt"):
        ctx.on_cleanup(
            _teardown(lambda k=key: s3.delete_object(Bucket=bucket, Key=k), "NoSuchBucket")
        )

    long_key = _refusal(
        lambda: s3.put_object(
            Bucket=bucket, Key="long-key.txt", Body=b"refused",
            Tagging=urlencode({"k" * 129: "v"}),
        )
    )
    assert long_key == _KEY_TOO_LONG, f"a 129-character key in x-amz-tagging answered {long_key!r}"
    status = _head_status(s3, bucket, "long-key.txt")
    assert status == 404, f"the refused upload left an object behind: HeadObject answered {status}"

    long_value = _refusal(
        lambda: s3.put_object(
            Bucket=bucket, Key="long-value.txt", Body=b"refused",
            Tagging=urlencode({"k": "v" * 257}),
        )
    )
    assert long_value == _VALUE_TOO_LONG, (
        f"a 257-character value in x-amz-tagging answered {long_value!r}"
    )
    status = _head_status(s3, bucket, "long-value.txt")
    assert status == 404, f"the refused upload left an object behind: HeadObject answered {status}"

    body = b"stored with tags at the limits"
    s3.put_object(
        Bucket=bucket, Key="at-limit.txt", Body=body, Tagging=urlencode({"k" * 128: "v" * 256})
    )
    got = s3.get_object(Bucket=bucket, Key="at-limit.txt")
    read = got["Body"].read()
    assert read == body, f"the accepted upload reads back {read!r}, wrote {body!r}"
    assert got.get("TagCount") == 1, f"GetObject reports TagCount {got.get('TagCount')!r}"
    stored = {
        t["Key"]: t["Value"]
        for t in s3.get_object_tagging(Bucket=bucket, Key="at-limit.txt")["TagSet"]
    }
    assert stored == {"k" * 128: "v" * 256}, (
        f"the header tag was stored as keys of lengths {sorted(len(k) for k in stored)} "
        f"with values of {sorted(len(v) for v in stored.values())}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
