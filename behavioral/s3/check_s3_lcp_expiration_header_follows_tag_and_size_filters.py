"""s3-lcp-expiration-header-follows-tag-and-size-filters."""

from __future__ import annotations

import datetime
import email.utils
import re
import sys
import time

from behavioral_harness import tags

CHECK = "s3-lcp-expiration-header-follows-tag-and-size-filters"
GROUP = "lifecycle-object-expiry"
SERVICES = ["s3"]

_RULES = [
    {"ID": "tagged", "Status": "Enabled", "Filter": {"Tag": {"Key": "tier", "Value": "scratch"}},
     "Expiration": {"Days": 2}},
    {"ID": "big", "Status": "Enabled", "Filter": {"ObjectSizeGreaterThan": 100},
     "Expiration": {"Days": 5}},
]


_EXPIRY_RE = re.compile(r'^expiry-date="([^"]+)", rule-id="([^"]+)"$')


def _parse_expiration(header):
    """(expiry datetime, rule id) out of an x-amz-expiration header, or None when it is absent."""
    if header is None:
        return None
    match = _EXPIRY_RE.match(header)
    assert match, f"x-amz-expiration header {header!r} does not have the documented shape"
    when = email.utils.parsedate_to_datetime(match.group(1))
    return when.astimezone(datetime.timezone.utc), match.group(2)


#: Bound on how long the object-side lifecycle evaluator may lag the GET view after a configuration
#: change: after a Disabled -> Enabled flip settled on GET, new objects stayed unstamped for ~135 s.
_STAMP_DEADLINE_S = 420


def _await_stamp(s3, bucket: str, prefix: str, body: bytes = b"x"):
    """Write a new key under prefix each round until one is stamped; return (key, head).
    A stamp is decided at write time, so each round writes a fresh object; this barrier separates
    a lagging evaluator from one that ignores the rule."""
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
    """Tag and size lifecycle filters decide which objects get x-amz-expiration: a tagged and a
    200-byte object get their rule's expiry, an untagged 1-byte object gets none, and tagging it
    afterward makes HeadObject name the tag rule."""
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx)
    s3.put_bucket_lifecycle_configuration(Bucket=bucket, LifecycleConfiguration={"Rules": _RULES})
    _settled(lambda: _lifecycle(s3, bucket), lambda r: _rule_ids(r) == ["tagged", "big"],
             description=f"the tag+size configuration on {bucket}")

    # Barrier: wait until the size rule stamps a fresh 200-byte object, so the evaluator holds this
    # configuration before the absence on x/plain can mean anything.
    _await_stamp(s3, bucket, "barrier/", b"z" * 200)
    s3.put_object(Bucket=bucket, Key="x/plain", Body=b"x")
    s3.put_object(Bucket=bucket, Key="x/tagged", Body=b"x", Tagging="tier=scratch")
    s3.put_object(Bucket=bucket, Key="x/big", Body=b"z" * 200)

    def stamp(key):
        head = s3.head_object(Bucket=bucket, Key=key)
        return head, _parse_expiration(head.get("Expiration"))

    head, got = stamp("x/tagged")
    assert got == (_expected_expiry(head["LastModified"], 2), "tagged"), (
        f"the tagged object expires {got!r}; the tag rule (2 days) matches it"
    )
    head, got = stamp("x/big")
    assert got == (_expected_expiry(head["LastModified"], 5), "big"), (
        f"the 200-byte object expires {got!r}; the ObjectSizeGreaterThan=100 rule (5 days) matches it"
    )
    head, got = stamp("x/plain")
    assert got is None, (
        f"the untagged 1-byte object carries x-amz-expiration {head.get('Expiration')!r}; no rule matches it"
    )

    s3.put_object_tagging(Bucket=bucket, Key="x/plain",
                          Tagging={"TagSet": [{"Key": "tier", "Value": "scratch"}]})
    head, got = stamp("x/plain")
    assert got == (_expected_expiry(head["LastModified"], 2), "tagged"), (
        f"after tagging, x/plain expires {got!r}; the tag rule now matches it"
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
    """Delete every object VERSION and delete marker, then the bucket;
    raise on any failure but NoSuchBucket."""
    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not empty {bucket}: {exc}") from exc
    try:
        s3.delete_bucket(Bucket=bucket)
    except Exception as exc:  # noqa: BLE001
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
    """Poll until `streak` consecutive reads satisfy predicate; return the last read.
    Lifecycle reads are eventually consistent and not monotonic: after a PUT or DELETE they can
    alternate between the new value and an older one, so one matching read is not convergence."""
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
