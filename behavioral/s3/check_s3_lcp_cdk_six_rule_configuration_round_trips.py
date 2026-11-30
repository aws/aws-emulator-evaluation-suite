"""s3-lcp-cdk-six-rule-configuration-round-trips."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "s3-lcp-cdk-six-rule-configuration-round-trips"
GROUP = "lifecycle-config"
SERVICES = ["s3"]

#: The six rules the lifecycle bucket declares, in declaration order, as the
#: S3 API spells them (CDK `lifecycleRules` with no `id`, so no ID is sent). Re-expressed from the
#: CDK L2 props, not copied prose: two transitions, two expirations (one under `logs/`), an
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


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A six-rule CDK-shaped lifecycle configuration reads back rule for rule, in declaration order.

    Each rule's filter shape (empty or Prefix) and its own action stay bound to it across all six
    rules, with no rule gaining an action or filter it was not given.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetBucketLifecycleConfiguration.html
    """
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx, versioned=True)

    resp = s3.put_bucket_lifecycle_configuration(
        Bucket=bucket, LifecycleConfiguration={"Rules": _CDK_RULES})
    assert resp.get("TransitionDefaultMinimumObjectSize") == "all_storage_classes_128K", (
        f"PUT answered TransitionDefaultMinimumObjectSize={resp.get('TransitionDefaultMinimumObjectSize')!r}, "
        f"expected the documented default 'all_storage_classes_128K'"
    )
    read = _settled(lambda: _lifecycle(s3, bucket),
                    lambda r: _is_config(r) and len(r["Rules"]) == len(_CDK_RULES),
                    description=f"the six-rule configuration on {bucket}")
    rules = read["Rules"]
    assert len(rules) == len(_CDK_RULES), f"expected {len(_CDK_RULES)} rules, got {rules!r}"
    for i, (sent, got) in enumerate(zip(_CDK_RULES, rules)):
        without_id = {k: v for k, v in got.items() if k != "ID"}
        assert without_id == sent, (
            f"rule {i} reads back as {without_id!r}, declared {sent!r} -- an action moved, a filter "
            f"changed shape, or a key was filled in that was never sent"
        )
    assert read.get("TransitionDefaultMinimumObjectSize") == "all_storage_classes_128K", (
        f"GET reports TransitionDefaultMinimumObjectSize={read.get('TransitionDefaultMinimumObjectSize')!r}"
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
