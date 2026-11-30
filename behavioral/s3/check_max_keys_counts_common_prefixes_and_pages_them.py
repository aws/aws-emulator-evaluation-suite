"""max-keys-counts-common-prefixes-and-pages-them."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "max-keys-counts-common-prefixes-and-pages-them"
GROUP = "subdirectory-listing"
SERVICES = ["s3"]

#: Five subdirectories, two objects in each, so a page boundary can fall INSIDE what the flat
#: listing would see as one directory.
_DIRS = ("alpha/", "bravo/", "charlie/", "delta/", "echo/")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Over a bucket holding only subdirectories, each CommonPrefix consumes one unit of MaxKeys
    regardless of how many objects it hides, KeyCount agrees with the page on every hop, and the
    continuation token drains all subdirectories across an uneven final page, each exactly once.
    """
    s3 = ctx.client("s3")
    bucket = _bucket(ctx, s3)
    for d in _DIRS:
        for leaf in ("a.txt", "b.txt"):
            s3.put_object(Bucket=bucket, Key=d + leaf, Body=b"x")

    pages: list[list[str]] = []
    truncation: list[bool] = []
    kwargs = {"Bucket": bucket, "Delimiter": "/", "MaxKeys": 2}
    for _ in range(10):  # bounded: 5 prefixes / 2 per page is 3 pages
        resp = s3.list_objects_v2(**kwargs)
        page = _prefixes(resp)
        assert _keys(resp) == [], f"no object sits at the root, got {_keys(resp)!r}"
        assert resp["KeyCount"] == len(page), (
            f"KeyCount {resp['KeyCount']!r} disagrees with the {len(page)} prefixes on the page"
        )
        pages.append(page)
        truncation.append(resp["IsTruncated"])
        if not resp["IsTruncated"]:
            break
        kwargs["ContinuationToken"] = resp["NextContinuationToken"]

    assert [len(p) for p in pages] == [2, 2, 1], (
        f"5 prefixes at MaxKeys=2 should page as [2, 2, 1]; got pages {pages!r}"
    )
    assert truncation == [True, True, False], f"IsTruncated per page was {truncation!r}"
    flat = [p for page in pages for p in page]
    assert flat == list(_DIRS), (
        f"following the token should yield each subdirectory exactly once, in order; got {flat!r}"
    )


def _bucket(ctx, s3, prefix: str = "sim2real-scn-subdir-") -> str:
    """A fresh bucket under a sim2real name; its teardown is registered before anything is seeded."""
    name = ctx.unique_name(prefix)
    kwargs = {"Bucket": name}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real-behav", "Value": "true"}]})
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
    """Delete the bucket policy, every object version and delete marker, then the bucket.

    A bucket holding only noncurrent versions still refuses DeleteBucket with BucketNotEmpty."""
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
    except Exception as exc:  # noqa: BLE001 - re-raised unless already gone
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
