"""s3-itc-list-rejected-for-a-bucket-that-does-not-exist."""

from __future__ import annotations

from behavioral_harness import tags


CHECK = "s3-itc-list-rejected-for-a-bucket-that-does-not-exist"
GROUP = "itc-config-rejected"
SERVICES = ["s3"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """List, Get and Put against an absent bucket answer NoSuchBucket/404, never the
    200-with-no-key answer an unconfigured bucket gives; the live bucket's own list is the
    control that pins the difference to existence, not configuration.
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-itc-nb-")
    assert _list_page(s3, bucket) == {"IsTruncated": False}, "the live control bucket must list 200 with no key"
    ghost = bucket + "-absent"
    cfg = {"Id": "x", "Status": "Enabled", "Tierings": [{"Days": 90, "AccessTier": "ARCHIVE_ACCESS"}]}
    expected = ("NoSuchBucket", "The specified bucket does not exist", 404)
    for label, fn in (
        ("List", lambda: s3.list_bucket_intelligent_tiering_configurations(Bucket=ghost)),
        ("Get", lambda: s3.get_bucket_intelligent_tiering_configuration(Bucket=ghost, Id="x")),
        ("Put", lambda: _put(s3, ghost, cfg)),
    ):
        got = _error(fn)
        assert got == expected, (
            f"{label} on the absent bucket {ghost!r} must be {expected!r}; got {got!r}"
        )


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
    """Delete every object version and delete marker, then the bucket; a failed delete raises.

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


def _error(fn) -> tuple[str, str, int]:
    """(code, message, HTTP status) fn() raises. Raises when the call SUCCEEDS: real AWS refuses it."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"], exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
