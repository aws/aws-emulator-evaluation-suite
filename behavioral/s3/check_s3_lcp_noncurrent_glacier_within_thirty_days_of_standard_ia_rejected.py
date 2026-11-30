"""s3-lcp-noncurrent-glacier-within-thirty-days-of-standard-ia-rejected."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-lcp-noncurrent-glacier-within-thirty-days-of-standard-ia-rejected"
GROUP = "lifecycle-config"
SERVICES = ["s3"]

_FILTER = {"Prefix": "tiered/"}

#: The control: noncurrent versions move to STANDARD_IA at 30 days and to GLACIER 30 days later.
_CONTROL = [{
    "ID": "noncurrent-ia-30-glacier-60",
    "Status": "Enabled",
    "Filter": _FILTER,
    "NoncurrentVersionTransitions": [
        {"NoncurrentDays": 30, "StorageClass": "STANDARD_IA"},
        {"NoncurrentDays": 60, "StorageClass": "GLACIER"},
    ],
}]

#: The ONE thing broken relative to the control: GLACIER only 10 days after STANDARD_IA.
_BAD = [{
    "ID": "noncurrent-ia-30-glacier-40",
    "Status": "Enabled",
    "Filter": _FILTER,
    "NoncurrentVersionTransitions": [
        {"NoncurrentDays": 30, "StorageClass": "STANDARD_IA"},
        {"NoncurrentDays": 40, "StorageClass": "GLACIER"},
    ],
}]

_BAD_MESSAGE = (
    "'NoncurrentDays' in the 'NoncurrentVersionTransition' action for StorageClass 'GLACIER' for "
    "filter '(prefix=tiered/)' must be 30 days more than 'filter '(prefix=tiered/)'' in the "
    "'NoncurrentVersionTransition' action for StorageClass 'STANDARD_IA'"
)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A noncurrent-version GLACIER transition under 30 days after its STANDARD_IA one is InvalidArgument.

    STANDARD_IA's 30-day minimum applies to noncurrent versions too, and the refused PUT leaves the stored rules unchanged.
    """
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx, s3, "sim2real-lcp-nc-")
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})

    # Positive control: the same rule with a 30-day gap lands and reads back.
    s3.put_bucket_lifecycle_configuration(Bucket=bucket, LifecycleConfiguration={"Rules": _CONTROL})
    before = _settled(lambda: _lifecycle(s3, bucket),
                      lambda r: _is_config(r) and _canon(r["Rules"]) == _canon(_CONTROL),
                      description=f"the control configuration on {bucket}")
    assert _canon(before["Rules"]) == _canon(_CONTROL), (
        f"the 30-day-gap noncurrent rule read back as {before['Rules']!r}"
    )

    got = _error(lambda: s3.put_bucket_lifecycle_configuration(
        Bucket=bucket, LifecycleConfiguration={"Rules": _BAD}))
    assert got == ("InvalidArgument", _BAD_MESSAGE), (
        f"NoncurrentDays STANDARD_IA@30 -> GLACIER@40 must be refused "
        f"{('InvalidArgument', _BAD_MESSAGE)!r}; got {got!r}"
    )

    # Effect absent: the refused write replaced nothing.
    after = _settled(lambda: _lifecycle(s3, bucket), _is_config,
                     description=f"the configuration on {bucket} after the refused write", streak=3)
    assert _canon(after["Rules"]) == _canon(_CONTROL), (
        f"the refused PUT changed the stored rules from {before['Rules']!r} to {after['Rules']!r}"
    )


def _make_bucket(ctx, s3, prefix: str) -> str:
    """Create a tagged bucket under a minted name and register its teardown at once."""
    bucket = ctx.unique_name(prefix)
    kwargs = {"Bucket": bucket}
    # us-east-1 is named only because CreateBucket refuses a LocationConstraint there.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return bucket


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket; raise unless already gone."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _lifecycle(s3, bucket: str):
    """The bucket's GetBucketLifecycleConfiguration body, or the error CODE it answered with."""
    try:
        resp = s3.get_bucket_lifecycle_configuration(Bucket=bucket)
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    resp.pop("ResponseMetadata", None)
    return resp


def _settled(probe, predicate, *, description: str, timeout_s: float = 90.0,
             interval_s: float = 1.0, streak: int = 5):
    """Poll until `streak` consecutive reads satisfy predicate; return the last read.

    Lifecycle reads shortly after a PUT can alternate between the new and an older value.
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


def _error(fn) -> tuple:
    """The (code, message) of the ClientError fn() raises; raises AssertionError on success."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error")


def _is_config(read) -> bool:
    return isinstance(read, dict) and "Rules" in read


def _canon(rules: list) -> list:
    """Rules reduced to ID, Status, Filter and noncurrent transitions sorted by day."""
    return sorted(
        ({"ID": r["ID"], "Status": r["Status"], "Filter": r.get("Filter"),
          "NoncurrentVersionTransitions": sorted(r.get("NoncurrentVersionTransitions") or [],
                                                 key=lambda t: t["NoncurrentDays"])}
         for r in rules),
        key=lambda r: r["ID"])


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
