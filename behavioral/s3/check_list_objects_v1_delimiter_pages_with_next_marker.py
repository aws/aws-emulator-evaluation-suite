"""list-objects-v1-delimiter-pages-with-next-marker."""

from __future__ import annotations

import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "list-objects-v1-delimiter-pages-with-next-marker"
GROUP = "subdirectory-listing"
SERVICES = ["s3"]

_SEED = ("alpha/1.txt", "bravo/2.txt", "charlie/3.txt", "delta/4.txt", "root.txt")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """ListObjects (v1) with a delimiter returns NextMarker naming the page's last prefix; resuming
    from it skips that prefix and matches ListObjectsV2. With no delimiter, NextMarker is absent."""
    s3 = ctx.client("s3")
    bucket = _bucket(ctx, s3)
    for key in _SEED:
        s3.put_object(Bucket=bucket, Key=key, Body=b"x")

    first = s3.list_objects(Bucket=bucket, Delimiter="/", MaxKeys=2)
    assert _prefixes(first) == ["alpha/", "bravo/"], f"page 1 prefixes were {_prefixes(first)!r}"
    assert first["IsTruncated"] is True, f"page 1 IsTruncated={first['IsTruncated']!r}"
    assert first.get("NextMarker") == "bravo/", (
        f"with a delimiter, NextMarker names the last entry on the page -- the prefix 'bravo/'; got "
        f"{first.get('NextMarker')!r}"
    )

    rest = s3.list_objects(Bucket=bucket, Delimiter="/", Marker=first["NextMarker"])
    assert _prefixes(rest) == ["charlie/", "delta/"], (
        f"resuming from 'bravo/' should skip the whole bravo/ prefix; got {_prefixes(rest)!r}"
    )
    assert _keys(rest) == ["root.txt"], f"the root object belongs on page 2, got {_keys(rest)!r}"
    assert rest["IsTruncated"] is False, f"page 2 IsTruncated={rest['IsTruncated']!r}"

    v2 = s3.list_objects_v2(Bucket=bucket, Delimiter="/")
    assert _prefixes(first) + _prefixes(rest) == _prefixes(v2), (
        f"v1 paged to {_prefixes(first) + _prefixes(rest)!r} but v2 reports {_prefixes(v2)!r}"
    )

    # Without a delimiter NextMarker is withheld even on a truncated page.
    undelimited = s3.list_objects(Bucket=bucket, MaxKeys=2)
    assert undelimited["IsTruncated"] is True, f"IsTruncated={undelimited['IsTruncated']!r}"
    assert "NextMarker" not in undelimited, (
        f"ListObjects without a delimiter returned NextMarker={undelimited.get('NextMarker')!r}; "
        f"it is only returned when a delimiter is specified"
    )


def _bucket(ctx, s3, prefix: str = "sim2real-scn-subdir-") -> str:
    """Create a fresh bucket and register its teardown before anything is seeded."""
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


def _poll(probe, predicate, *, timeout_s=60.0, interval_s=2.0, description="condition"):
    """Poll probe() until predicate(result) holds; return it, or fail naming the last result."""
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
