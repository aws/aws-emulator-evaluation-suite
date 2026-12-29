"""delete-objects-1001-entries-naming-one-key-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-objects-1001-entries-naming-one-key-rejected"
GROUP = "batch-delete"
SERVICES = ["s3"]

_KEY = "inbox/message.eml"
_LIMIT = 1000


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the listed not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_and_delete(s3, bucket: str) -> None:
    """Remove every object in ``bucket``, then the bucket itself."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _refusal(fn):
    """``(code, message)`` of the error ``fn`` raises; a call that succeeds fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the request to be refused, it succeeded: {result.get('Deleted')!r}")


def _present(s3, bucket: str) -> bool:
    try:
        s3.head_object(Bucket=bucket, Key=_KEY)
    except ClientError as exc:
        if exc.response["ResponseMetadata"]["HTTPStatusCode"] == 404:
            return False
        raise
    return True


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """DeleteObjects counts the entries it is sent, not the distinct keys: 1001 entries naming one
    key are refused as MalformedXML and delete nothing, while 1000 such entries delete the key.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_DeleteObjects.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-cap1k-").lower()[:63]
    # us-east-1 refuses an explicit LocationConstraint naming itself.
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_teardown(lambda b=bucket: _empty_and_delete(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key=_KEY, Body=b"kept until the accepted batch")
    assert _present(s3, bucket), f"{_KEY!r} is not readable after its put"

    over = [{"Key": _KEY}] * (_LIMIT + 1)
    got = _refusal(lambda: s3.delete_objects(Bucket=bucket, Delete={"Objects": over}))
    assert got == ("MalformedXML", "The XML you provided was not well-formed or did not validate "
                   "against our published schema"), f"1001 entries for one key drew {got!r}"
    assert _present(s3, bucket), "the refused batch still deleted the key"

    at_limit = [{"Key": _KEY}] * _LIMIT
    answer = s3.delete_objects(Bucket=bucket, Delete={"Objects": at_limit})
    assert answer.get("Errors", []) == [], f"1000 entries drew errors: {answer.get('Errors')!r}"
    keys = [d["Key"] for d in answer.get("Deleted", [])]
    assert keys == [_KEY], f"1000 entries for one key reported {len(keys)} deletions"
    assert not _present(s3, bucket), "the accepted batch left the key readable"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
