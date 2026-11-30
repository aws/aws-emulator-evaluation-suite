"""custom-delimiter-groups-on-a-non-slash-string."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "custom-delimiter-groups-on-a-non-slash-string"
GROUP = "subdirectory-listing"
SERVICES = ["s3"]

_SEED = ("2024-01-a.log", "2024-02-b.log", "2025-01-c.log", "2026--x.log", "readme", "docs/a.txt")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A delimiter is any string: '-' and the two-character '--' each group on their own boundary.

    The service groups on whatever Delimiter the caller passes, not just '/'. The two-character
    case catches a delimiter matched as a character set rather than as a literal string.
    """
    s3 = ctx.client("s3")
    bucket = _bucket(ctx, s3)
    for key in _SEED:
        s3.put_object(Bucket=bucket, Key=key, Body=b"x")

    dash = s3.list_objects_v2(Bucket=bucket, Delimiter="-")
    assert _prefixes(dash) == ["2024-", "2025-", "2026-"], (
        f"Delimiter='-' should group on the first dash: ['2024-', '2025-', '2026-'], got "
        f"{_prefixes(dash)!r}"
    )
    assert _keys(dash) == ["docs/a.txt", "readme"], (
        f"keys with no '-' stay in Contents ('/' is not special here); got {_keys(dash)!r}"
    )

    double = s3.list_objects_v2(Bucket=bucket, Delimiter="--")
    assert _prefixes(double) == ["2026--"], (
        f"Delimiter='--' matches only the literal two-character string; got {_prefixes(double)!r}"
    )
    assert len(_keys(double)) == len(_SEED) - 1, (
        f"every key but '2026--x.log' stays in Contents under '--'; got {_keys(double)!r}"
    )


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
    """Delete the bucket policy, every object VERSION and delete marker, then the bucket."""
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3")
    try:
        s3.delete_bucket_policy(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("NoSuchBucket", "NoSuchBucketPolicy"):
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
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
