"""put-object-user-metadata-at-two-kib-stored-and-one-byte-more-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-object-user-metadata-at-two-kib-stored-and-one-byte-more-rejected"
GROUP = "limits"
SERVICES = ["s3"]

_LIMIT = 2048
_TOO_LARGE = "Your metadata headers exceed the maximum allowed metadata size"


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


def _refusal(fn) -> dict:
    """The Error element of the refusal ``fn`` draws; a success raises, quoting the result."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _empty_and_delete(s3, bucket: str) -> None:
    """Remove every object the check wrote, then the bucket itself."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _metadata(total_bytes: int) -> dict:
    """Two entries whose keys and values add up to ``total_bytes`` UTF-8 bytes."""
    first_value = "p" * 1000
    second_value = "q" * (total_bytes - len("alpha") - len(first_value) - len("beta"))
    return {"alpha": first_value, "beta": second_value}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """User metadata whose keys plus values total exactly 2 KB is stored whole on PutObject;
    one byte more is refused MetadataTooLarge with its measured size, and no object is written.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/UsingMetadata.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-mdput-")
    create = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete(s3, bucket), "NoSuchBucket"))

    at_limit = _metadata(_LIMIT)
    assert sum(len(k.encode()) + len(v.encode()) for k, v in at_limit.items()) == _LIMIT, (
        f"control metadata is not {_LIMIT} bytes: {at_limit!r}"
    )
    body = b"metadata boundary control body\n"
    s3.put_object(Bucket=bucket, Key="at-limit.txt", Body=body, Metadata=at_limit)

    head = s3.head_object(Bucket=bucket, Key="at-limit.txt")
    assert head["Metadata"] == at_limit, (
        f"stored metadata differs from the {_LIMIT}-byte set written: "
        f"keys {sorted(head['Metadata'])!r}, value lengths "
        f"{ {k: len(v) for k, v in head['Metadata'].items()}!r}"
    )
    got = s3.get_object(Bucket=bucket, Key="at-limit.txt")
    assert got["Body"].read() == body, "the at-limit object did not return the bytes written"

    over = _metadata(_LIMIT + 1)
    err = _refusal(lambda: s3.put_object(
        Bucket=bucket, Key="over-limit.txt", Body=body, Metadata=over))
    assert (err.get("Code"), err.get("Message")) == ("MetadataTooLarge", _TOO_LARGE), (
        f"a {_LIMIT + 1}-byte metadata set drew {err.get('Code')!r}: {err.get('Message')!r}"
    )
    assert (err.get("Size"), err.get("MaxSizeAllowed")) == (str(_LIMIT + 1), str(_LIMIT)), (
        f"refusal reported Size {err.get('Size')!r} and MaxSizeAllowed "
        f"{err.get('MaxSizeAllowed')!r}, expected {_LIMIT + 1} and {_LIMIT}"
    )

    missing = _refusal(lambda: s3.head_object(Bucket=bucket, Key="over-limit.txt"))
    assert missing.get("Code") == "404", (
        f"the refused key answered HeadObject with {missing!r}, expected 404"
    )
    listed = s3.list_objects_v2(Bucket=bucket)
    keys = sorted(o["Key"] for o in listed.get("Contents", []))
    assert keys == ["at-limit.txt"], f"bucket holds {keys!r}, expected only the at-limit object"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
