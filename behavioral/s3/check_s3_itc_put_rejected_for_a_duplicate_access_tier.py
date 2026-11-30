"""s3-itc-put-rejected-for-a-duplicate-access-tier."""

from __future__ import annotations

from behavioral_harness import tags


CHECK = "s3-itc-put-rejected-for-a-duplicate-access-tier"
GROUP = "itc-config-rejected"
SERVICES = ["s3"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Put naming ARCHIVE_ACCESS twice is InvalidAccessTier (400), even with two legal day counts;
    the refused document changes nothing already stored.
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-itc-neg-")
    control = {"Id": "both-once", "Status": "Enabled", "Tierings": [{"Days": 90, "AccessTier": "ARCHIVE_ACCESS"}, {"Days": 180, "AccessTier": "DEEP_ARCHIVE_ACCESS"}]}
    _put(s3, bucket, control)
    stored = s3.get_bucket_intelligent_tiering_configuration(
        Bucket=bucket, Id=control["Id"])["IntelligentTieringConfiguration"]
    assert stored == control, f"the positive control must be accepted and read back verbatim; got {stored!r}"

    bad = {"Id": "twice", "Status": "Enabled", "Tierings": [{"Days": 90, "AccessTier": "ARCHIVE_ACCESS"}, {"Days": 100, "AccessTier": "ARCHIVE_ACCESS"}]}
    code, status, message = _error(lambda: s3.put_bucket_intelligent_tiering_configuration(
        Bucket=bucket, Id=bad["Id"], IntelligentTieringConfiguration=bad))
    assert code == "InvalidAccessTier", f"the refused document must be InvalidAccessTier; got {code!r}"
    assert status == 400, f"InvalidAccessTier must carry HTTP 400; got {status!r}"
    assert message == (
        "All Access Tiers in a configuration must be unique. Found duplicate entry for ARCHIVE_ACCESS."
    ), f"InvalidAccessTier for a duplicate ARCHIVE_ACCESS must carry S3's own message; got {message!r}"

    ids = [e["Id"] for e in _list_page(s3, bucket).get("IntelligentTieringConfigurationList") or []]
    assert ids == [control["Id"]], f"a refused Put must store nothing; the bucket lists {ids!r}"


def _new_bucket(ctx, s3, prefix: str) -> str:
    """Create a bucket in the account's region and register its teardown immediately."""
    bucket = ctx.unique_name(prefix)
    kwargs = {"Bucket": bucket}
    # us-east-1 is the one region where CreateBucketConfiguration must be omitted.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, bucket))
    return bucket


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket.

    Intelligent-Tiering configurations are bucket sub-resources and go with the bucket, so they
    need no teardown of their own.
    """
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


def _put(s3, bucket: str, config: dict) -> None:
    """PutBucketIntelligentTieringConfiguration with the query Id taken from the document."""
    s3.put_bucket_intelligent_tiering_configuration(
        Bucket=bucket, Id=config["Id"], IntelligentTieringConfiguration=config)


def _list_page(s3, bucket: str, **kwargs) -> dict:
    """One ListBucketIntelligentTieringConfigurations page minus ResponseMetadata: which KEYS are
    present is part of the claim (an unconfigured bucket omits the list key entirely)."""
    resp = s3.list_bucket_intelligent_tiering_configurations(Bucket=bucket, **kwargs)
    return {k: v for k, v in resp.items() if k != "ResponseMetadata"}


def _error(fn) -> tuple[str, int, str]:
    """(code, HTTP status, message) fn() raises. Raises when the call SUCCEEDS: real AWS rejects it."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], exc.response["ResponseMetadata"]["HTTPStatusCode"], err["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
