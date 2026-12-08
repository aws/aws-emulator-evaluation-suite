"""update-run-cache-unknown-cache-behavior-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-run-cache-unknown-cache-behavior-rejected"
GROUP = "validation"
SERVICES = ["omics"]

_UNKNOWN_BEHAVIOR = "CACHE_NEVER"
# The message template; the enum set after it is read, not pinned, since AWS may add a cacheBehavior value.
_REFUSED_PREFIX = (
    f"1 validation error detected: Value '{_UNKNOWN_BEHAVIOR}' at 'cacheBehavior' failed to satisfy "
    "constraint: Member must satisfy enum value set: ["
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call) -> tuple[str, str]:
    """The (code, message) ``call`` is refused with; an unexpected success fails the check."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {out!r}")


def _wait_s(ctx, cap_s: float, reserve_s: float) -> float:
    """A wait bounded by the time left less ``reserve_s``, with a 15 s floor."""
    return max(15.0, min(cap_s, ctx.time_left() - reserve_s))


def _cache_reads(ctx, omics, cache_id: str, field: str, want: str) -> dict:
    deadline = time.monotonic() + _wait_s(ctx, 90.0, 60.0)
    while True:
        got = omics.get_run_cache(id=cache_id)
        if got.get(field) == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"run cache {field} is {got.get(field)!r}, expected {want!r}")
        time.sleep(2)


def _listed(omics, cache_id: str) -> list[dict]:
    rows = []
    for page in omics.get_paginator("list_run_caches").paginate():
        rows.extend(item for item in page.get("items", []) if item["id"] == cache_id)
    return rows


def _delete_cache(ctx, omics, cache_id: str) -> None:
    omics.delete_run_cache(id=cache_id)
    deadline = time.monotonic() + _wait_s(ctx, 60.0, 20.0)
    while True:
        try:
            status = omics.get_run_cache(id=cache_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"run cache still {status!r} after its delete")
        time.sleep(2)


def _empty_and_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateRunCache refuses a cacheBehavior outside CACHE_ON_FAILURE and CACHE_ALWAYS and applies
    none of the request, while the same update with CACHE_ALWAYS is applied and listed.

    Reference: https://docs.aws.amazon.com/omics/latest/api/API_UpdateRunCache.html
    """
    s3 = ctx.client("s3")
    omics = ctx.client("omics")

    bucket = ctx.unique_name("sim2real-omics-rcval-").lower()
    # us-east-1 is S3's default Region, where CreateBucket takes no LocationConstraint
    where = {} if ctx.region == "us-east-1" else {"CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    first_name = ctx.unique_name("sim2real-cache-")
    cache_id = omics.create_run_cache(
        cacheS3Location=f"s3://{bucket}/calls/",
        requestId=ctx.unique_name("rcval-"),
        name=first_name,
        cacheBehavior="CACHE_ON_FAILURE",
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_teardown(lambda: _delete_cache(ctx, omics, cache_id), "ResourceNotFoundException"))
    _cache_reads(ctx, omics, cache_id, "status", "ACTIVE")

    second_name = ctx.unique_name("sim2real-cache-")
    got = _refusal(lambda: omics.update_run_cache(id=cache_id, name=second_name, cacheBehavior=_UNKNOWN_BEHAVIOR))
    listed = got[1][len(_REFUSED_PREFIX) : -1].split(", ")
    assert got == ("ValidationException", _REFUSED_PREFIX + ", ".join(listed) + "]"), f"refusal was {got!r}"
    assert all(v.isupper() and v.replace("_", "").isalpha() for v in listed), f"enum set reads {listed!r}"
    assert {"CACHE_ON_FAILURE", "CACHE_ALWAYS"} <= set(listed), f"enum set lacks a documented value: {listed!r}"
    assert _UNKNOWN_BEHAVIOR not in listed, f"enum set lists {_UNKNOWN_BEHAVIOR!r}"

    after = omics.get_run_cache(id=cache_id)
    kept = (after["name"], after["cacheBehavior"])
    assert kept == (first_name, "CACHE_ON_FAILURE"), f"refused update changed name/behavior to {kept!r}"

    omics.update_run_cache(id=cache_id, name=second_name, cacheBehavior="CACHE_ALWAYS")
    applied = _cache_reads(ctx, omics, cache_id, "cacheBehavior", "CACHE_ALWAYS")
    assert applied["name"] == second_name, f"accepted update left name {applied['name']!r}"

    rows = _listed(omics, cache_id)
    shown = [(r["name"], r["cacheBehavior"]) for r in rows]
    assert shown == [(second_name, "CACHE_ALWAYS")], f"ListRunCaches shows the cache as {shown!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
