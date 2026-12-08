"""delete-objects-refuses-a-checksum-algorithm-outside-its-enum."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'delete-objects-refuses-a-checksum-algorithm-outside-its-enum'
GROUP = 'validation'
SERVICES = ['s3']

_ALGORITHM_HEADER = "x-amz-sdk-checksum-algorithm"
_OUTSIDE_ENUM = "CRC16"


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


def _refusal(fn) -> tuple[int, dict]:
    """The HTTP status and Error block ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], exc.response["Error"]
    raise AssertionError(f"expected the request to be refused, but it succeeded: {result!r}")


def _keys(s3, bucket: str, prefix: str) -> list[str]:
    found = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        found.extend(o["Key"] for o in page.get("Contents", []))
    return sorted(found)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A multi-object delete naming a checksum algorithm outside the enum is refused as a whole
    and deletes nothing, while the same delete under CRC32C removes exactly the named key.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-s3-mdck-").lower()
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.get_waiter("bucket_exists").wait(Bucket=bucket, WaiterConfig={"Delay": 2, "MaxAttempts": 30})

    kept, removed = "tray/kept.txt", "tray/removed.txt"
    for key in (kept, removed):
        s3.put_object(Bucket=bucket, Key=key, Body=key.encode())
        ctx.on_cleanup(_teardown(lambda k=key: s3.delete_object(Bucket=bucket, Key=k), "NoSuchKey"))
    assert _keys(s3, bucket, "tray/") == [kept, removed], (
        f"listing after the two writes: {_keys(s3, bucket, 'tray/')!r}"
    )

    def _rename_algorithm(request, **_):
        sent = request.headers.get(_ALGORITHM_HEADER)
        assert sent, f"the SDK sent no {_ALGORITHM_HEADER} header; headers: {sorted(request.headers)!r}"
        del request.headers[_ALGORITHM_HEADER]
        request.headers[_ALGORITHM_HEADER] = _OUTSIDE_ENUM

    event = "before-sign.s3.DeleteObjects"
    s3.meta.events.register(event, _rename_algorithm)
    try:
        status, error = _refusal(lambda: s3.delete_objects(
            Bucket=bucket, Delete={"Objects": [{"Key": kept}], "Quiet": False}))
    finally:
        s3.meta.events.unregister(event, _rename_algorithm)
    assert status == 400, f"refusal status: expected 400, got {status!r}"
    assert error.get("Code") == "InvalidRequest", f"refusal code: {error!r}"
    expected = f"Value for {_ALGORITHM_HEADER} header is invalid."
    assert error.get("Message") == expected, (
        f"refusal message: expected {expected!r}, got {error.get('Message')!r}"
    )
    assert _keys(s3, bucket, "tray/") == [kept, removed], (
        f"the refused delete removed a key: listing is {_keys(s3, bucket, 'tray/')!r}"
    )

    done = s3.delete_objects(
        Bucket=bucket, Delete={"Objects": [{"Key": removed}], "Quiet": False},
        ChecksumAlgorithm="CRC32C",
    )
    assert [d["Key"] for d in done.get("Deleted", [])] == [removed] and not done.get("Errors"), (
        f"the CRC32C delete answered {done!r}"
    )
    assert _keys(s3, bucket, "tray/") == [kept], (
        f"after the CRC32C delete the listing is {_keys(s3, bucket, 'tray/')!r}, expected only {kept!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
