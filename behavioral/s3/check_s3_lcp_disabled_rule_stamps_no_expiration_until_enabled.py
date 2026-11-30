"""s3-lcp-disabled-rule-stamps-no-expiration-until-enabled."""

from __future__ import annotations

import datetime
import email.utils
import re
import time

from behavioral_harness import tags

CHECK = "s3-lcp-disabled-rule-stamps-no-expiration-until-enabled"
GROUP = "lifecycle-object-expiry"
SERVICES = ["s3"]

def _rules(off_status: str) -> list:
    return [
        {"ID": "off", "Status": off_status, "Filter": {"Prefix": "off/"}, "Expiration": {"Days": 1}},
        {"ID": "on", "Status": "Enabled", "Filter": {"Prefix": "on/"}, "Expiration": {"Days": 4}},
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


#: Bound on how long the OBJECT-side lifecycle evaluator may lag the GET view after a configuration
#: change. Measured on real AWS: after a Disabled -> Enabled flip had settled on GET, new objects
#: kept coming back unstamped for about 135 s (41 writes) before the first was stamped.
_STAMP_DEADLINE_S = 420


def _await_stamp(s3, bucket: str, prefix: str, body: bytes = b"x"):
    """Write a NEW key under prefix each round until one is stamped; return (key, head).

    A stamp is decided when the object is written, so re-reading an old object proves nothing --
    each round must write a fresh one. The barrier is what separates "the evaluator has not caught
    up" from "the evaluator ignores the rule", which otherwise share one observable: no header.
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
    """A Disabled rule stamps nothing on the objects it matches; enabling it makes it stamp them.

    The configuration reads the same with the rule disabled, so only the object side shows whether
    Status is honoured; the enabled sibling is the positive control that evaluation is live at all.
    """
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx)
    s3.put_bucket_lifecycle_configuration(Bucket=bucket,
                                          LifecycleConfiguration={"Rules": _rules("Disabled")})
    _settled(lambda: _lifecycle(s3, bucket),
             lambda r: _is_config(r) and [x["Status"] for x in r["Rules"]] == ["Disabled", "Enabled"],
             description=f"the off/on configuration on {bucket}")

    # Barrier and positive control in one: the enabled rule's stamp proves the evaluator holds THIS
    # configuration before the disabled rule's absence is read.
    _key, on = _await_stamp(s3, bucket, "on/a")
    s3.put_object(Bucket=bucket, Key="off/a", Body=b"x")
    assert _parse_expiration(on.get("Expiration")) == (_expected_expiry(on["LastModified"], 4), "on"), (
        f"positive control: on/a carries {on.get('Expiration')!r}; the enabled 4-day rule matches it"
    )
    off = s3.head_object(Bucket=bucket, Key="off/a")
    assert off.get("Expiration") is None, (
        f"off/a carries x-amz-expiration {off.get('Expiration')!r} while its only matching rule is Disabled"
    )

    s3.put_bucket_lifecycle_configuration(Bucket=bucket,
                                          LifecycleConfiguration={"Rules": _rules("Enabled")})
    _settled(lambda: _lifecycle(s3, bucket),
             lambda r: _is_config(r) and [x["Status"] for x in r["Rules"]] == ["Enabled", "Enabled"],
             description=f"the re-enabled configuration on {bucket}")
    # The object-side evaluator converges LATER than the GET view (see _STAMP_DEADLINE_S), so the
    # stamp is awaited on fresh keys and the first stamped one is graded exactly.
    _key, now = _await_stamp(s3, bucket, "off/b")
    assert _parse_expiration(now.get("Expiration")) == (_expected_expiry(now["LastModified"], 1), "off"), (
        f"once enabled, an off/ object carries {now.get('Expiration')!r}; the 1-day rule matches it"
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
    """Delete every object VERSION and delete marker, then the bucket; a failure raises."""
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
