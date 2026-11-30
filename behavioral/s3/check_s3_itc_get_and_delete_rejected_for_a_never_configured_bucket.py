"""s3-itc-get-and-delete-rejected-for-a-never-configured-bucket."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags


CHECK = "s3-itc-get-and-delete-rejected-for-a-never-configured-bucket"
GROUP = "itc-config-rejected"
SERVICES = ["s3"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Get/Delete by an arbitrary Id on a bucket that has never stored any configuration are
    NoSuchConfiguration/404, same as probing an unknown Id among existing ones, and the failed
    probes leave the per-bucket store able to accept and list a real Put right after.
    """
    s3 = ctx.client("s3")
    bare = _new_bucket(ctx, s3, "sim2real-scn-itc-clin-")

    for label, fn in (
        ("Get", lambda: s3.get_bucket_intelligent_tiering_configuration(Bucket=bare, Id="probe")),
        ("Delete", lambda: s3.delete_bucket_intelligent_tiering_configuration(Bucket=bare, Id="probe")),
    ):
        code, status, message = _error(fn)
        assert (code, status, message) == ("NoSuchConfiguration", 404, "The specified configuration does not exist."), (
            f"{label} by an arbitrary Id on a never-configured bucket must be NoSuchConfiguration/404 "
            f"'The specified configuration does not exist.'; got {(code, status, message)!r}"
        )

    conf = {"Id": "MyIntelligentTieringConfig", "Status": "Enabled",
            "Filter": {"Prefix": "documents/"},
            "Tierings": [{"Days": 90, "AccessTier": "ARCHIVE_ACCESS"}]}
    _put(s3, bare, conf)
    entries = s3.list_bucket_intelligent_tiering_configurations(Bucket=bare).get(
        "IntelligentTieringConfigurationList") or []
    assert [e["Id"] for e in entries] == ["MyIntelligentTieringConfig"], (
        f"a Put right after the failed probes must still list; got {entries!r}"
    )
    assert _get(s3, bare, conf["Id"]) == conf, (
        f"the Put right after the failed probes must read back exactly what was stored; "
        f"got {_get(s3, bare, conf['Id'])!r}"
    )


# ===== helpers (self-contained) =====
def _new_bucket(ctx, s3, prefix: str) -> str:
    """Create a tagged bucket in the account's region and register its teardown immediately."""
    bucket = ctx.unique_name(prefix)
    kwargs = {"Bucket": bucket}
    # us-east-1 is the one region where CreateBucketConfiguration must be omitted.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real-check", "Value": CHECK}]})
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
        return err["Code"], exc.response["ResponseMetadata"]["HTTPStatusCode"], err.get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
