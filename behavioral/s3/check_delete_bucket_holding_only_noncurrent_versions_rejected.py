"""delete-bucket-holding-only-noncurrent-versions-rejected."""

from __future__ import annotations

import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "delete-bucket-holding-only-noncurrent-versions-rejected"
GROUP = "estate-teardown"
SERVICES = ["s3"]

#: The exact message real AWS returns with this refusal.
_BUCKET_NOT_EMPTY_MSG = (
    'The bucket you tried to delete is not empty. You must delete all versions in '
    'the bucket.'
)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A versioned bucket whose ListObjectsV2 is empty still fails DeleteBucket with BucketNotEmpty
    while a noncurrent version and a delete marker remain; once both are deleted it succeeds."""
    s3 = ctx.client("s3")
    bucket = _bucket(ctx, s3)
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    s3.put_object(Bucket=bucket, Key="documents/sample.txt", Body=b"Hello world!!.")
    s3.delete_object(Bucket=bucket, Key="documents/sample.txt")

    listing = s3.list_objects_v2(Bucket=bucket)
    assert listing["KeyCount"] == 0, f"the current-version view should be empty; KeyCount={listing['KeyCount']!r}"

    code, message = _error(lambda: s3.delete_bucket(Bucket=bucket))
    assert code == "BucketNotEmpty", (
        f"DeleteBucket on a bucket holding a noncurrent version and a delete marker raised {code!r}, "
        f"expected BucketNotEmpty"
    )
    assert message == _BUCKET_NOT_EMPTY_MSG, (
        f"the BucketNotEmpty refusal must carry the exact message {_BUCKET_NOT_EMPTY_MSG!r}; "
        f"got {message!r}"
    )
    chain = s3.list_object_versions(Bucket=bucket)
    left = len(chain.get("Versions") or []) + len(chain.get("DeleteMarkers") or [])
    assert left == 2, f"the refused delete must leave the version and the marker; found {left}"

    objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
            for v in (chain.get("Versions") or []) + (chain.get("DeleteMarkers") or [])]
    resp = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
    assert not resp.get("Errors"), f"DeleteObjects reported per-key errors {resp.get('Errors')!r}"
    gone = s3.delete_bucket(Bucket=bucket)
    status = gone["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 204, f"positive control: DeleteBucket on the emptied bucket answered HTTP {status!r}"


def _bucket(ctx, s3, prefix: str = "sim2real-scn-subdir-") -> str:
    """A fresh bucket; its teardown is registered before anything is seeded."""
    name = ctx.unique_name(prefix)
    kwargs = {"Bucket": name}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, name))
    return name


def _prefixes(resp: dict) -> list[str]:
    """The CommonPrefixes of one listing page, in the order the service returned them."""
    return [p["Prefix"] for p in resp.get("CommonPrefixes") or []]


def _keys(resp: dict) -> list[str]:
    """The object keys of one listing page, in the order the service returned them."""
    return [o["Key"] for o in resp.get("Contents") or []]


def _error(fn) -> tuple[str, str]:
    """(code, message) of the AWS error fn() raises; raises AssertionError on SUCCESS."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error to read")


def _poll(probe, predicate, *, timeout_s=60.0, interval_s=2.0, description="condition"):
    """Poll probe() until predicate(result) holds; return the result, or fail naming the last one."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Delete the bucket policy, every object VERSION and delete marker, then the bucket.

    A bucket holding only noncurrent versions still refuses DeleteBucket with BucketNotEmpty,
    which ctx.on_cleanup would swallow, leaking the bucket silently.
    """
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3")
    try:
        s3.delete_bucket_policy(Bucket=bucket)
    except ClientError as err:
        if err.response["Error"]["Code"] != "NoSuchBucket":
            raise
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return  # the check already deleted it
        raise RuntimeError(f"could not empty {bucket}: {exc}") from exc
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not empty {bucket}: {exc}") from exc
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise RuntimeError(f"could not delete bucket {bucket}: {exc}") from exc
    except Exception as exc:  # noqa: BLE001
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not delete bucket {bucket}: {exc}") from exc


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
