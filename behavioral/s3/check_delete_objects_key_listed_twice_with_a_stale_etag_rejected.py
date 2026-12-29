"""delete-objects-key-listed-twice-with-a-stale-etag-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-objects-key-listed-twice-with-a-stale-etag-rejected"
GROUP = "multi-object-delete"
SERVICES = ["s3"]

_KEY = "guarded/ledger.txt"
_FIRST = b"first revision of the ledger"
_SECOND = b"second revision, the one stored now"
_PRECONDITION = "At least one of the pre-conditions you specified did not hold"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_and_delete(s3, bucket: str) -> None:
    """Remove every object of the bucket, then the bucket itself."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _error(fn):
    """(Error.Code, Error.Message) of the refusal ``fn`` raises; an unexpected success fails."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """DeleteObjects naming one key twice under the ETag of an overwritten revision reports one
    PreconditionFailed error for the key and keeps the object; the same pair under the current
    ETag deletes it.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_DeleteObjects.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-dupetag-").lower()
    cfg = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **cfg)
    ctx.on_cleanup(_teardown(lambda b=bucket: _empty_and_delete(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    stale = s3.put_object(Bucket=bucket, Key=_KEY, Body=_FIRST)["ETag"]
    current = s3.put_object(Bucket=bucket, Key=_KEY, Body=_SECOND)["ETag"]
    assert stale != current, f"two different bodies produced one ETag {current!r}"

    refused = s3.delete_objects(
        Bucket=bucket,
        Delete={"Objects": [{"Key": _KEY, "ETag": stale}, {"Key": _KEY, "ETag": stale}]},
    )
    deleted = [d["Key"] for d in refused.get("Deleted", [])]
    assert deleted == [], f"entries under a stale ETag were reported deleted: {deleted!r}"
    errors = [(e["Key"], e["Code"], e["Message"]) for e in refused.get("Errors", [])]
    assert errors == [(_KEY, "PreconditionFailed", _PRECONDITION)], (
        f"the stale-ETag pair was reported as {errors!r}"
    )

    kept = s3.get_object(Bucket=bucket, Key=_KEY)
    body = kept["Body"].read()
    assert body == _SECOND and kept["ETag"] == current, (
        f"after the refused delete the key holds {body!r} with ETag {kept['ETag']!r}"
    )

    allowed = s3.delete_objects(
        Bucket=bucket,
        Delete={"Objects": [{"Key": _KEY, "ETag": current}, {"Key": _KEY, "ETag": current}]},
    )
    errors_after = allowed.get("Errors", [])
    assert errors_after == [], f"the current-ETag pair produced errors: {errors_after!r}"
    gone_keys = {d["Key"] for d in allowed.get("Deleted", [])}
    assert gone_keys == {_KEY}, f"the current-ETag pair reported {sorted(gone_keys)!r} deleted"
    gone = _error(lambda: s3.get_object(Bucket=bucket, Key=_KEY))
    assert gone == ("NoSuchKey", "The specified key does not exist."), (
        f"reading the key after the conditional delete answered {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
