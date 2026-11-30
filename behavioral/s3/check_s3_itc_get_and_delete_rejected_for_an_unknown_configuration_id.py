"""s3-itc-get-and-delete-rejected-for-an-unknown-configuration-id."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags


CHECK = "s3-itc-get-and-delete-rejected-for-an-unknown-configuration-id"
GROUP = "itc-config-rejected"
SERVICES = ["s3"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Get and Delete of an unknown Id are both NoSuchConfiguration/404 with S3's exact message;
    the known Id on the same bucket stays readable and the failed Delete does not remove it.
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-itc-unk-")
    known = {"Id": "known", "Status": "Enabled",
             "Tierings": [{"Days": 90, "AccessTier": "ARCHIVE_ACCESS"}]}
    _put(s3, bucket, known)
    assert _get(s3, bucket, "known") == known, "the positive control must read back before the probes"

    expected_message = "The specified configuration does not exist."

    code, status, message = _error(lambda: s3.get_bucket_intelligent_tiering_configuration(Bucket=bucket, Id="unknown"))
    assert (code, status, message) == ("NoSuchConfiguration", 404, expected_message), (
        f"Get of an unknown Id must be NoSuchConfiguration/404 with {expected_message!r}; "
        f"got {(code, status, message)!r}"
    )
    code, status, message = _error(lambda: s3.delete_bucket_intelligent_tiering_configuration(Bucket=bucket, Id="unknown"))
    assert (code, status, message) == ("NoSuchConfiguration", 404, expected_message), (
        f"Delete of an unknown Id must be NoSuchConfiguration/404 with {expected_message!r}, not a "
        f"quiet no-op; got {(code, status, message)!r}"
    )
    assert _get(s3, bucket, "known") == known, "a refused Delete must leave the known configuration intact"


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


def _get(s3, bucket: str, config_id: str) -> dict:
    """The stored document, exactly as GetBucketIntelligentTieringConfiguration returns it."""
    return s3.get_bucket_intelligent_tiering_configuration(
        Bucket=bucket, Id=config_id)["IntelligentTieringConfiguration"]


def _error(fn) -> tuple[str, int, str]:
    """(code, HTTP status, message) fn() raises. Raises when the call SUCCEEDS: real AWS refuses it."""
    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], exc.response["ResponseMetadata"]["HTTPStatusCode"], err["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
