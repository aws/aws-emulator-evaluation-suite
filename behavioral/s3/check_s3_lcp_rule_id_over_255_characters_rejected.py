"""s3-lcp-rule-id-over-255-characters-rejected."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "s3-lcp-rule-id-over-255-characters-rejected"
GROUP = "lifecycle-config"
SERVICES = ["s3"]


#: The exact message S3 returns for an over-limit lifecycle rule ID, confirmed by real-AWS replay.
_ID_TOO_LONG_MESSAGE = "ID length should not exceed allowed limit of 255"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A 256-character rule ID rejects the WHOLE document, even beside an otherwise-valid new rule.

    The invalid rule does not get dropped while its sibling lands: the refused PUT leaves the
    bucket's existing configuration untouched, not partially replaced by the valid half.
    """
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx)
    at_limit = "r" * 255
    s3.put_bucket_lifecycle_configuration(Bucket=bucket, LifecycleConfiguration={"Rules": [
        {"ID": at_limit, "Status": "Enabled", "Filter": {}, "Expiration": {"Days": 3}}]})
    read = _settled(lambda: _lifecycle(s3, bucket), lambda r: _rule_ids(r) == [at_limit],
                    description=f"the 255-character rule ID on {bucket}")
    assert _rule_ids(read) == [at_limit], f"the 255-character ID read back as {_rule_ids(read)!r}"

    mixed = [
        {"ID": "extra-valid-rule", "Status": "Enabled", "Filter": {}, "Expiration": {"Days": 5}},
        {"ID": "r" * 256, "Status": "Enabled", "Filter": {}, "Expiration": {"Days": 3}},
    ]
    code, message = _error(lambda: s3.put_bucket_lifecycle_configuration(
        Bucket=bucket, LifecycleConfiguration={"Rules": mixed}))
    assert code == "InvalidArgument", f"a 256-character rule ID: expected InvalidArgument, got {code!r}"
    assert message == _ID_TOO_LONG_MESSAGE, f"a 256-character rule ID: expected {_ID_TOO_LONG_MESSAGE!r}, got {message!r}"
    after = _settled(lambda: _lifecycle(s3, bucket), _is_config,
                     description=f"the configuration on {bucket} after the refused write", streak=3)
    assert _rule_ids(after) == [at_limit], (
        f"a document with one invalid rule must be refused WHOLE, not applied for its valid half: "
        f"the rules are now {_rule_ids(after)!r}"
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
    """The AWS (code, message) fn() raises; raises AssertionError when the call SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error")


def _is_config(read) -> bool:
    return isinstance(read, dict) and "Rules" in read


def _rule_ids(read) -> list:
    return [r.get("ID") for r in read["Rules"]] if _is_config(read) else []


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
