"""delete-objects-with-a-key-listed-twice-removes-it-without-errors."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-objects-with-a-key-listed-twice-removes-it-without-errors"
GROUP = "multi-object-delete"
SERVICES = ["s3"]

_DOOMED = "repeat/listed-twice.txt"
_KEPT = "repeat/kept.txt"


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


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A DeleteObjects request naming one key twice deletes that key and reports no error,
    while a key the request does not name keeps its bytes.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_DeleteObjects.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-dupdel-").lower()
    cfg = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **cfg)
    ctx.on_cleanup(_teardown(lambda b=bucket: _empty_and_delete(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    s3.put_object(Bucket=bucket, Key=_DOOMED, Body=b"to be removed")
    s3.put_object(Bucket=bucket, Key=_KEPT, Body=b"stays put")

    resp = s3.delete_objects(
        Bucket=bucket,
        Delete={"Objects": [{"Key": _DOOMED}, {"Key": _DOOMED}], "Quiet": False},
    )
    errors = resp.get("Errors", [])
    assert errors == [], f"a key listed twice produced per-key errors: {errors!r}"
    deleted = {d["Key"] for d in resp.get("Deleted", [])}
    assert deleted == {_DOOMED}, f"Deleted named {sorted(deleted)!r}, expected only {_DOOMED!r}"

    gone = _error(lambda: s3.get_object(Bucket=bucket, Key=_DOOMED))
    assert gone == ("NoSuchKey", "The specified key does not exist."), (
        f"reading the deleted key answered {gone!r}"
    )
    kept = s3.get_object(Bucket=bucket, Key=_KEPT)["Body"].read()
    assert kept == b"stays put", f"the unnamed key now holds {kept!r}"

    listed = {
        o["Key"]
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix="repeat/")
        for o in page.get("Contents", [])
    }
    assert listed == {_KEPT}, f"the listing after the delete holds {sorted(listed)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
