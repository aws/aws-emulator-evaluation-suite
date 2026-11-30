"""delete-marker-hides-a-subdirectory-only-from-the-current-listing."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "delete-marker-hides-a-subdirectory-only-from-the-current-listing"
GROUP = "subdirectory-listing"
SERVICES = ["s3"]

_ESTATE_KEY = "documents/sample.txt"
_ESTATE_BODY = b"Hello world!!."


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """On a versioned bucket, a DeleteObject writes a delete marker instead of removing anything.

    documents/ drops out of the current-version listing but survives in ListObjectVersions until
    the marker itself is deleted, which restores the subdirectory to the current listing.
    """
    s3 = ctx.client("s3")
    bucket = _bucket(ctx, s3)
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    put = s3.put_object(Bucket=bucket, Key=_ESTATE_KEY, Body=_ESTATE_BODY)
    s3.put_object(Bucket=bucket, Key="media/a.jpg", Body=b"jpeg")
    assert put.get("VersionId"), f"a put on a versioned bucket returned no VersionId: {put!r}"

    before = s3.list_objects_v2(Bucket=bucket, Delimiter="/")
    assert _prefixes(before) == ["documents/", "media/"], f"before delete: {_prefixes(before)!r}"

    deleted = s3.delete_object(Bucket=bucket, Key=_ESTATE_KEY)
    assert deleted.get("DeleteMarker") is True, (
        f"an unversioned-id delete on a versioned bucket must write a delete marker; got "
        f"{ {k: v for k, v in deleted.items() if k != 'ResponseMetadata'} !r}"
    )

    current = s3.list_objects_v2(Bucket=bucket, Delimiter="/")
    assert _prefixes(current) == ["media/"], (
        f"with its only object behind a delete marker, documents/ must vanish from the current "
        f"listing; got {_prefixes(current)!r}"
    )

    versions = s3.list_object_versions(Bucket=bucket, Delimiter="/")
    assert _prefixes(versions) == ["documents/", "media/"], (
        f"ListObjectVersions must still report documents/ (a version and a marker live there); got "
        f"{_prefixes(versions)!r}"
    )
    chain = s3.list_object_versions(Bucket=bucket, Prefix="documents/")
    vers = [(v["Key"], v["VersionId"], v["IsLatest"]) for v in chain.get("Versions") or []]
    marks = [(m["Key"], m["IsLatest"]) for m in chain.get("DeleteMarkers") or []]
    assert vers == [(_ESTATE_KEY, put["VersionId"], False)], (
        f"the original version must survive as noncurrent; got {vers!r}"
    )
    assert marks == [(_ESTATE_KEY, True)], f"the delete marker must be the latest; got {marks!r}"

    # Repair: removing the marker restores the original version and the subdirectory with it.
    s3.delete_object(Bucket=bucket, Key=_ESTATE_KEY, VersionId=deleted["VersionId"])
    restored = s3.list_objects_v2(Bucket=bucket, Delimiter="/")
    assert _prefixes(restored) == ["documents/", "media/"], (
        f"deleting the marker must bring documents/ back; got {_prefixes(restored)!r}"
    )
    body = s3.get_object(Bucket=bucket, Key=_ESTATE_KEY)["Body"].read()
    assert body == _ESTATE_BODY, f"the restored object holds {body!r}, expected {_ESTATE_BODY!r}"


def _bucket(ctx, s3, prefix: str = "sim2real-scn-subdir-") -> str:
    """A fresh bucket under a sim2real name; its teardown is registered before anything is seeded."""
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


def _error_code(fn) -> str:
    """The AWS error code fn() raises.

    Raises when the call SUCCEEDS instead of returning a falsy sentinel.
    """
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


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

    Versions matter here: these buckets are versioned like the estate's, and a bucket holding only
    noncurrent versions still refuses DeleteBucket with BucketNotEmpty, which ctx.on_cleanup would
    swallow, leaking the bucket silently.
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
