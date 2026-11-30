"""s3-lcp-object-expiration-header-names-the-earliest-matching-rule."""

from __future__ import annotations

import datetime
import email.utils
import re
import time

from behavioral_harness import tags

CHECK = "s3-lcp-object-expiration-header-names-the-earliest-matching-rule"
GROUP = "lifecycle-object-expiry"
SERVICES = ["s3"]

#: Six rules sent without IDs: two transitions, two expirations (one under `logs/`), an
#: incomplete-multipart abort, and a `temp/` rule pairing an expiration with a noncurrent-version
#: expiration -- which is why the bucket is versioned.
_CDK_RULES = [
    {"Status": "Enabled", "Filter": {}, "Transitions": [{"Days": 30, "StorageClass": "STANDARD_IA"}]},
    {"Status": "Enabled", "Filter": {}, "Transitions": [{"Days": 90, "StorageClass": "GLACIER"}]},
    {"Status": "Enabled", "Filter": {}, "Expiration": {"Days": 365}},
    {"Status": "Enabled", "Filter": {"Prefix": "logs/"}, "Expiration": {"Days": 30}},
    {"Status": "Enabled", "Filter": {}, "AbortIncompleteMultipartUpload": {"DaysAfterInitiation": 7}},
    {"Status": "Enabled", "Filter": {"Prefix": "temp/"}, "Expiration": {"Days": 7},
     "NoncurrentVersionExpiration": {"NoncurrentDays": 1}},
]

#: key -> index of the rule whose expiration must win for it. Every key matches the 365-day
#: all-objects rule; logs/ and temp/ are ALSO matched by a shorter one, and the earliest expiry wins.
_WINNER = {"logs/app.log": 3, "reports/q3.csv": 2, "temp/scratch.bin": 5}


_EXPIRY_RE = re.compile(r'^expiry-date="([^"]+)", rule-id="([^"]+)"$')


def _parse_expiration(header):
    """(expiry datetime, rule id) out of an x-amz-expiration header, or None when it is absent."""
    if header is None:
        return None
    match = _EXPIRY_RE.match(header)
    assert match, f"x-amz-expiration header {header!r} does not have the documented shape"
    when = email.utils.parsedate_to_datetime(match.group(1))
    return when.astimezone(datetime.timezone.utc), match.group(2)


#: Bound on how long the OBJECT-side lifecycle evaluator may lag the GET view after a configuration
#: change; new objects have come back unstamped for about 135 s after GET had settled.
_STAMP_DEADLINE_S = 420


def _await_stamp(s3, bucket: str, prefix: str, body: bytes = b"x"):
    """Write a NEW key under prefix each round until one is stamped; return (key, head).

    A stamp is decided at write time, so each round writes a fresh object rather than re-reading.
    """
    deadline = time.monotonic() + _STAMP_DEADLINE_S
    n, head = 0, None
    while time.monotonic() < deadline:
        n += 1
        key = f"{prefix}{n:03d}"
        s3.put_object(Bucket=bucket, Key=key, Body=body)
        head = s3.head_object(Bucket=bucket, Key=key)
        if head.get("Expiration") is not None:
            print(f"  [barrier] {prefix}* stamped on write {n}")
            return key, head
        time.sleep(3)
    raise AssertionError(
        f"no object under {prefix!r} was stamped within {_STAMP_DEADLINE_S}s ({n} writes); "
        f"last HeadObject {head!r}")


def _expected_expiry(last_modified, days: int):
    """Creation time + Days, rounded UP to the next midnight UTC -- the documented computation."""
    target = last_modified.astimezone(datetime.timezone.utc) + datetime.timedelta(days=days)
    midnight = target.replace(hour=0, minute=0, second=0, microsecond=0)
    if midnight < target:
        midnight += datetime.timedelta(days=1)
    return midnight


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Each object's x-amz-expiration names its earliest matching expiration rule and computed date.
    The date is LastModified + Days rounded up to midnight UTC; PutObject and HeadObject must agree.
    Rules are sent without IDs, so the rule-id must be one GetBucketLifecycleConfiguration reveals.
    """
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx, versioned=True)
    s3.put_bucket_lifecycle_configuration(Bucket=bucket, LifecycleConfiguration={"Rules": _CDK_RULES})
    read = _settled(lambda: _lifecycle(s3, bucket),
                    lambda r: _is_config(r) and len(r["Rules"]) == len(_CDK_RULES),
                    description=f"the six-rule configuration on {bucket}")
    ids = _rule_ids(read)
    assert len(ids) == len(_CDK_RULES), f"expected six rule ids, got {ids!r}"

    # Barrier: the object-side evaluator lags the GET view, so wait until a fresh object is stamped
    # by the catch-all rule before grading the three keys.
    _await_stamp(s3, bucket, "barrier/")
    for key, winner in _WINNER.items():
        put = s3.put_object(Bucket=bucket, Key=key, Body=b"lifecycle probe")
        head = s3.head_object(Bucket=bucket, Key=key)
        got = _parse_expiration(head.get("Expiration"))
        assert got is not None, f"HeadObject on {key!r} carries no x-amz-expiration; every key matches a rule"
        days = _CDK_RULES[winner]["Expiration"]["Days"]
        want = (_expected_expiry(head["LastModified"], days), ids[winner])
        assert got == want, (
            f"{key!r} (LastModified {head['LastModified']!r}) expires {got!r}, expected {want!r}: "
            f"rule {winner} ({days} days) is the earliest matching expiration"
        )
        assert _parse_expiration(put.get("Expiration")) == got, (
            f"PutObject answered x-amz-expiration {put.get('Expiration')!r} for {key!r} but "
            f"HeadObject answers {head.get('Expiration')!r}"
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
