"""s3-lcp-more-than-1000-rules-rejected."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "s3-lcp-more-than-1000-rules-rejected"
GROUP = "lifecycle-config"
SERVICES = ["s3"]

#: Submission order for the 1000-rule positive control: descending, so it disagrees with the
#: ascending alphabetical order of the IDs themselves -- a read-back that happened to match
#: ascending order would not tell "preserves submission order" apart from "sorts by ID".
_DESCENDING = list(range(999, -1, -1))


def _rules(ids) -> list:
    return [{"ID": f"r{i:04d}", "Status": "Enabled", "Filter": {"Prefix": f"p{i:04d}/"},
             "Expiration": {"Days": 3}} for i in ids]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """1000 rules land in their submitted order, not sorted by ID; 1001 are refused MalformedXML.

    The documented ceiling, one past it, with the at-ceiling configuration as the positive
    control, submitted out of ID order; the refusal must leave that order untouched too.
    """
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx)
    s3.put_bucket_lifecycle_configuration(
        Bucket=bucket, LifecycleConfiguration={"Rules": _rules(_DESCENDING)})
    read = _settled(lambda: _lifecycle(s3, bucket),
                    lambda r: _is_config(r) and len(r["Rules"]) == 1000,
                    description=f"the 1000-rule configuration on {bucket}", streak=3)
    assert _rule_ids(read) == [f"r{i:04d}" for i in _DESCENDING], (
        f"the 1000-rule configuration, submitted in descending order, must read back in that same "
        f"order rather than sorted by ID; first ids {_rule_ids(read)[:3]!r}"
    )

    error = _error(lambda: s3.put_bucket_lifecycle_configuration(
        Bucket=bucket, LifecycleConfiguration={"Rules": _rules([1000, *_DESCENDING])}))
    expected_message = (
        "The XML you provided was not well-formed or did not validate against our published schema"
    )
    assert error == ("MalformedXML", expected_message), (
        f"1001 rules: expected ('MalformedXML', {expected_message!r}), got {error!r}"
    )
    after = _settled(lambda: _lifecycle(s3, bucket), _is_config,
                     description=f"the configuration on {bucket} after the refused write", streak=3)
    assert after["Rules"] == read["Rules"], (
        f"the refused 1001-rule PUT must leave the stored 1000-rule document, and its order, "
        f"untouched; it was {read['Rules']!r} and is now {after['Rules']!r}"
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


def _error(fn) -> tuple:
    """The (code, message) fn() raises; raises AssertionError when the call SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _is_config(read) -> bool:
    return isinstance(read, dict) and "Rules" in read


def _rule_ids(read) -> list:
    return [r.get("ID") for r in read["Rules"]] if _is_config(read) else []


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
