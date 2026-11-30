"""put-object-tag-value-of-257-two-byte-letters-rejected."""
from __future__ import annotations

from urllib.parse import urlencode

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-object-tag-value-of-257-two-byte-letters-rejected"
GROUP = "object-tagging"
SERVICES = ["s3"]

_LIMIT = 256
_LETTER = "é"  # one character, two bytes in UTF-8
_REFUSAL = ("InvalidTag", "The TagValue you have provided is invalid")


def _refusal(call) -> tuple:
    """(code, message) of the refused call; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was accepted, answering {answer!r}")


def _remove_bucket(s3, bucket: str) -> None:
    """Delete every object in ``bucket`` and then the bucket; any other failure raises."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for item in page.get("Contents") or []:
                s3.delete_object(Bucket=bucket, Key=item["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _head_status(s3, bucket: str, key: str) -> int:
    """HTTP status of HeadObject on ``key``: 200 when it exists, the error status otherwise."""
    try:
        return s3.head_object(Bucket=bucket, Key=key)["ResponseMetadata"]["HTTPStatusCode"]
    except ClientError as exc:
        return exc.response["ResponseMetadata"]["HTTPStatusCode"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """PutObject limits an x-amz-tagging value by characters, not bytes: 256 two-byte letters are
    stored exactly, and 257 of them are refused InvalidTag with no object written.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/tagging-managing.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-tagchars-")
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(lambda: _remove_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    longest = _LETTER * _LIMIT
    s3.put_object(Bucket=bucket, Key="notes/longest.txt", Body=b"longest",
                  Tagging=urlencode({"remark": longest}))
    stored = s3.get_object_tagging(Bucket=bucket, Key="notes/longest.txt")["TagSet"]
    assert stored == [{"Key": "remark", "Value": longest}], (
        f"a value of {_LIMIT} two-byte letters came back as {stored!r}")

    got = _refusal(lambda: s3.put_object(
        Bucket=bucket, Key="notes/over.txt", Body=b"over",
        Tagging=urlencode({"remark": _LETTER * (_LIMIT + 1)})))
    assert got == _REFUSAL, (
        f"a value of {_LIMIT + 1} two-byte letters gave {got!r}, expected {_REFUSAL!r}")
    status = _head_status(s3, bucket, "notes/over.txt")
    assert status == 404, f"the refused upload left an object behind: HeadObject answered {status}"

    listed = sorted(item["Key"] for page in s3.get_paginator("list_objects_v2").paginate(
        Bucket=bucket, Prefix="notes/") for item in page.get("Contents") or [])
    assert listed == ["notes/longest.txt"], (
        f"the bucket lists {listed!r}; expected only the accepted upload")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
