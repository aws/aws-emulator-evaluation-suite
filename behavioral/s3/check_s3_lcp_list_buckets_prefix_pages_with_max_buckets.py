"""s3-lcp-list-buckets-prefix-pages-with-max-buckets."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "s3-lcp-list-buckets-prefix-pages-with-max-buckets"
GROUP = "list-buckets"
SERVICES = ["s3"]


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListBuckets with Prefix returns exactly the check's three buckets, pages them 2 + 1 with
    MaxBuckets=2 and a ContinuationToken, reports each BucketRegion as the run's region, and returns
    nothing for a prefix that matches no bucket."""
    s3 = ctx.client("s3")
    base = ctx.unique_name("sim2real-lcp-lb-")
    names = [f"{base}-{s}" for s in ("a", "b", "c")]
    for name in names:
        kwargs = {"Bucket": name}
        # us-east-1 only because CreateBucket refuses a LocationConstraint there; region is ctx.region.
        if ctx.region != "us-east-1":
            kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
        s3.create_bucket(**kwargs)
        ctx.on_cleanup(lambda n=name: _empty_and_delete_bucket(ctx, n))

    listed = _settled(lambda: sorted(b["Name"] for b in s3.list_buckets(Prefix=base)["Buckets"]),
                      lambda got: got == names, description=f"the three buckets under {base}", streak=2)
    assert listed == names, f"ListBuckets(Prefix) returned {listed!r}"

    page1 = s3.list_buckets(Prefix=base, MaxBuckets=2)
    assert page1.get("Prefix") == base, f"page 1 echoes Prefix {page1.get('Prefix')!r}"
    first = [b["Name"] for b in page1["Buckets"]]
    assert len(first) == 2, f"MaxBuckets=2 returned {first!r}"
    assert page1.get("ContinuationToken"), f"page 1 of 3 buckets carries no ContinuationToken: {page1!r}"
    page2 = s3.list_buckets(Prefix=base, MaxBuckets=2, ContinuationToken=page1["ContinuationToken"])
    second = [b["Name"] for b in page2["Buckets"]]
    assert "ContinuationToken" not in page2, f"the last page still carries a token: {page2.get('ContinuationToken')!r}"
    assert first + second == names, (
        f"the pages {first!r} + {second!r} do not partition {names!r} in name order"
    )
    regions = {b["Name"]: b.get("BucketRegion") for b in page1["Buckets"] + page2["Buckets"]}
    assert set(regions.values()) == {ctx.region}, f"BucketRegion per bucket is {regions!r}, expected {ctx.region!r}"

    empty = s3.list_buckets(Prefix=base + "-zzz")
    assert empty["Buckets"] == [], f"a prefix matching nothing returned {empty['Buckets']!r}"


def _make_bucket(ctx, prefix: str = "sim2real-lcp-", *, versioned: bool = False) -> str:
    """Create a bucket under a minted name and register its teardown BEFORE anything else runs."""
    s3 = ctx.client("s3")
    bucket = ctx.unique_name(prefix)
    kwargs = {"Bucket": bucket}
    # us-east-1 is named only because CreateBucket REFUSES a LocationConstraint there; the bucket
    # is always created in ctx.region.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, bucket))
    if versioned:
        s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    return bucket


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Delete every object VERSION and delete marker, then the bucket; raise unless already gone."""
    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
    except Exception as exc:  # noqa: BLE001 - re-raised unless already gone
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not empty {bucket}: {exc}") from exc
    try:
        s3.delete_bucket(Bucket=bucket)
    except Exception as exc:  # noqa: BLE001 - re-raised unless already gone
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not delete bucket {bucket}: {exc}") from exc


def _lifecycle(s3, bucket: str):
    """The bucket's GetBucketLifecycleConfiguration body, or the error CODE it answered with."""
    from botocore.exceptions import ClientError

    try:
        resp = s3.get_bucket_lifecycle_configuration(Bucket=bucket)
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    resp.pop("ResponseMetadata", None)
    return resp


def _settled(probe, predicate, *, description: str, timeout_s: float = 90.0,
             interval_s: float = 1.0, streak: int = 5):
    """Poll until `streak` CONSECUTIVE reads satisfy predicate; return the last read.

    A bucket's lifecycle configuration is eventually consistent, and not monotonically: measured on
    real AWS, reads taken in the seconds after a PUT or a DELETE alternate between the new value and
    an OLDER one (one read after a delete returned the configuration from two PUTs earlier). A
    single matching read is therefore not convergence; a run of them is.
    """
    deadline = time.monotonic() + timeout_s
    run, last = 0, None
    while time.monotonic() < deadline:
        last = probe()
        run = run + 1 if predicate(last) else 0
        if run >= streak:
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not settled within {timeout_s}s. Last read: {last!r}")


def _error_code(fn) -> str:
    """The AWS error code fn() raises; raises AssertionError when the call SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _is_config(read) -> bool:
    return isinstance(read, dict) and "Rules" in read


def _rule_ids(read) -> list:
    return [r.get("ID") for r in read["Rules"]] if _is_config(read) else []


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
