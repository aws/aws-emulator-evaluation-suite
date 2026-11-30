"""s3-lcp-omitted-rule-ids-are-generated-distinct-and-stable."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "s3-lcp-omitted-rule-ids-are-generated-distinct-and-stable"
GROUP = "lifecycle-config"
SERVICES = ["s3"]

_RULES = [
    {"Status": "Enabled", "Filter": {"Prefix": "a/"}, "Expiration": {"Days": 10}},
    {"ID": "named", "Status": "Enabled", "Filter": {"Prefix": "b/"}, "Expiration": {"Days": 20}},
    {"Status": "Enabled", "Filter": {"Prefix": "c/"}, "Expiration": {"Days": 30}},
    {"Status": "Enabled", "Filter": {"Prefix": "d/"}, "Expiration": {"Days": 40}},
]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A rule sent without an ID gets one: non-empty, at most 255 chars, distinct, and stable.
    The caller-supplied ID is kept, rule order is preserved, and a second read returns the same IDs.
    """
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx)
    s3.put_bucket_lifecycle_configuration(Bucket=bucket, LifecycleConfiguration={"Rules": _RULES})
    first = _settled(lambda: _lifecycle(s3, bucket),
                     lambda r: _is_config(r) and len(r["Rules"]) == len(_RULES),
                     description=f"the four-rule configuration on {bucket}")
    ids = _rule_ids(first)
    assert len(ids) == len(_RULES), f"expected {len(_RULES)} rule ids, got {ids!r}"
    assert ids[1] == "named", f"the caller-supplied ID came back as {ids[1]!r}, expected 'named'"
    for i in (0, 2, 3):
        assert isinstance(ids[i], str) and 0 < len(ids[i]) <= 255, (
            f"rule {i} was sent without an ID and reads back with ID {ids[i]!r}; S3 must mint one"
        )
    assert len(set(ids)) == len(ids), f"the rule IDs are not distinct: {ids!r}"
    prefixes = [r["Filter"]["Prefix"] for r in first["Rules"]]
    assert prefixes == ["a/", "b/", "c/", "d/"], f"the rules read back in order {prefixes!r}"
    second = _settled(lambda: _lifecycle(s3, bucket), _is_config,
                      description=f"a second read of {bucket}", streak=3)
    assert _rule_ids(second) == ids, (
        f"the minted IDs changed between reads: {ids!r} then {_rule_ids(second)!r}"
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

    Lifecycle reads are not monotonic: just after a PUT or DELETE they can return an OLDER value.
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
