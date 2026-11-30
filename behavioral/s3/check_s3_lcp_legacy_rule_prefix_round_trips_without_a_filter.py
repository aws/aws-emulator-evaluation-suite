"""s3-lcp-legacy-rule-prefix-round-trips-without-a-filter."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "s3-lcp-legacy-rule-prefix-round-trips-without-a-filter"
GROUP = "lifecycle-config"
SERVICES = ["s3"]

_LEGACY = [{"ID": "legacy", "Status": "Enabled", "Prefix": "logs/", "Expiration": {"Days": 3}}]
_MODERN = [{"ID": "modern", "Status": "Enabled", "Filter": {"Prefix": "logs/"}, "Expiration": {"Days": 3}}]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A rule declared with the legacy top-level Prefix reads back Prefix-kept, no Filter invented
    (and the reverse for a modern Filter.Prefix rule), and each GET body is itself valid PUT input
    that reproduces the identical document: GET is not rendering one shape while storing another.
    """
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx)

    s3.put_bucket_lifecycle_configuration(Bucket=bucket, LifecycleConfiguration={"Rules": _LEGACY})
    read = _settled(lambda: _lifecycle(s3, bucket), lambda r: _rule_ids(r) == ["legacy"],
                    description=f"the legacy-prefix rule on {bucket}")
    rule = read["Rules"][0]
    assert rule.get("Prefix") == "logs/", f"the legacy rule reads back as {rule!r}, Prefix lost"
    assert "Filter" not in rule, f"the legacy rule grew a Filter it was never sent: {rule!r}"

    # Echo: the exact body GET just returned is itself valid PUT input, and PUTting it back
    # unchanged reproduces the identical document -- GET is not rendering a shape its own PUT
    # would reject or normalise differently on a second pass.
    s3.put_bucket_lifecycle_configuration(Bucket=bucket, LifecycleConfiguration={"Rules": [rule]})
    echoed = _settled(lambda: _lifecycle(s3, bucket), lambda r: _rule_ids(r) == ["legacy"],
                      description=f"the echoed legacy-prefix rule on {bucket}")
    assert echoed["Rules"][0] == rule, (
        f"PUTting the legacy rule's own GET body back changed it: sent {rule!r}, read back "
        f"{echoed['Rules'][0]!r}"
    )

    s3.put_bucket_lifecycle_configuration(Bucket=bucket, LifecycleConfiguration={"Rules": _MODERN})
    read = _settled(lambda: _lifecycle(s3, bucket), lambda r: _rule_ids(r) == ["modern"],
                    description=f"the filter-scoped rule on {bucket}")
    rule = read["Rules"][0]
    assert rule.get("Filter") == {"Prefix": "logs/"}, f"the modern rule reads back as {rule!r}"
    assert "Prefix" not in rule, f"the modern rule grew a top-level Prefix: {rule!r}"

    s3.put_bucket_lifecycle_configuration(Bucket=bucket, LifecycleConfiguration={"Rules": [rule]})
    echoed = _settled(lambda: _lifecycle(s3, bucket), lambda r: _rule_ids(r) == ["modern"],
                      description=f"the echoed filter-scoped rule on {bucket}")
    assert echoed["Rules"][0] == rule, (
        f"PUTting the modern rule's own GET body back changed it: sent {rule!r}, read back "
        f"{echoed['Rules'][0]!r}"
    )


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
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    if versioned:
        s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    return bucket


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Delete every object VERSION and delete marker, then the bucket; a failed delete raises."""
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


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


def _is_config(read) -> bool:
    return isinstance(read, dict) and "Rules" in read


def _rule_ids(read) -> list:
    return [r.get("ID") for r in read["Rules"]] if _is_config(read) else []


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
