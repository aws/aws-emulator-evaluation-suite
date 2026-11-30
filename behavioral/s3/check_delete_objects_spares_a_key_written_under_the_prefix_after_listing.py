"""delete-objects-spares-a-key-written-under-the-prefix-after-listing."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-objects-spares-a-key-written-under-the-prefix-after-listing"
GROUP = "objects"
SERVICES = ["s3"]

_PREFIX = "season/"
_LISTED = {f"{_PREFIX}alpha.txt": b"alpha", f"{_PREFIX}beta.txt": b"beta",
           f"{_PREFIX}deep/gamma.txt": b"gamma"}
_LATE = f"{_PREFIX}late.txt"
_NEVER = f"{_PREFIX}never-written.txt"
_OUTSIDE = "elsewhere/kept.txt"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes are swallowed."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _make_bucket(ctx, s3, name: str) -> None:
    kwargs = {"Bucket": name}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)


def _drop_bucket(s3, name: str) -> None:
    keys = [o["Key"] for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name)
            for o in page.get("Contents", [])]
    if keys:
        s3.delete_objects(Bucket=name, Delete={"Objects": [{"Key": k} for k in keys]})
    s3.delete_bucket(Bucket=name)


def _keys_under(s3, bucket: str, prefix: str) -> list[str]:
    pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix)
    return sorted(o["Key"] for page in pages for o in page.get("Contents", []))


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """DeleteObjects removes exactly the keys it names: an object written under the same prefix
    after the listing survives, a never-written key is reported deleted, and other prefixes stay.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_DeleteObjects.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/using-folders.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-delsel-")
    _make_bucket(ctx, s3, bucket)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket,
                          Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    for key, body in _LISTED.items():
        s3.put_object(Bucket=bucket, Key=key, Body=body)
    s3.put_object(Bucket=bucket, Key=_OUTSIDE, Body=b"outside")

    listed = _keys_under(s3, bucket, _PREFIX)
    assert listed == sorted(_LISTED), f"the prefix listed {listed!r}, expected {sorted(_LISTED)!r}"

    s3.put_object(Bucket=bucket, Key=_LATE, Body=b"written after the listing")

    named = listed + [_NEVER]
    answer = s3.delete_objects(Bucket=bucket, Delete={"Objects": [{"Key": k} for k in named]})
    deleted = sorted(d["Key"] for d in answer.get("Deleted", []))
    assert deleted == sorted(named), (
        f"DeleteObjects reported {deleted!r} deleted, expected every named key {sorted(named)!r}"
    )
    assert "Errors" not in answer or answer["Errors"] == [], (
        f"DeleteObjects reported per-key errors {answer.get('Errors')!r}"
    )

    remaining = _keys_under(s3, bucket, _PREFIX)
    assert remaining == [_LATE], (
        f"after the delete the prefix lists {remaining!r}, expected only the later key [{_LATE!r}]"
    )
    late_body = s3.get_object(Bucket=bucket, Key=_LATE)["Body"].read()
    assert late_body == b"written after the listing", f"the later key reads back {late_body!r}"
    outside_body = s3.get_object(Bucket=bucket, Key=_OUTSIDE)["Body"].read()
    assert outside_body == b"outside", f"the key outside the prefix reads back {outside_body!r}"

    gone = f"{_PREFIX}alpha.txt"
    got = _error(lambda: s3.get_object(Bucket=bucket, Key=gone))
    assert got == ("NoSuchKey", "The specified key does not exist."), (
        f"reading a deleted key gave {got!r}"
    )
    never = _error(lambda: s3.head_object(Bucket=bucket, Key=_NEVER))
    assert never == ("404", "Not Found"), (
        f"the never-written key answered HEAD with {never!r}, expected ('404', 'Not Found')"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
