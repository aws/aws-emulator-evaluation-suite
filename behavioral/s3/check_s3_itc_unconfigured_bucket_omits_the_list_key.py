"""s3-itc-unconfigured-bucket-omits-the-list-key."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags


CHECK = "s3-itc-unconfigured-bucket-omits-the-list-key"
GROUP = "itc-derivation"
SERVICES = ["s3"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A bucket with no configuration lists with the IntelligentTieringConfigurationList key ABSENT,
    not an empty list, and the call answers 200 rather than a NoSuch* refusal. A configured sibling
    is the control.
    """
    s3 = ctx.client("s3")
    bare = _new_bucket(ctx, s3, "sim2real-scn-itc-bare-")
    configured = _new_bucket(ctx, s3, "sim2real-scn-itc-conf-")
    _put(s3, configured, {"Id": "on", "Status": "Enabled",
                          "Tierings": [{"Days": 90, "AccessTier": "ARCHIVE_ACCESS"}]})

    ctrl = _list_page(s3, configured)
    assert [e["Id"] for e in ctrl.get("IntelligentTieringConfigurationList") or []] == ["on"], (
        f"the configured control must list its one configuration; got {ctrl!r}"
    )
    page = _list_page(s3, bare)
    assert page == {"IsTruncated": False}, (
        f"an unconfigured bucket must answer exactly {{'IsTruncated': False}} with the list key absent; got {page!r}"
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
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real-check", "Value": CHECK}]})
    return bucket


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket; raise unless already gone.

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


def _list_page(s3, bucket: str, **kwargs) -> dict:
    """One ListBucketIntelligentTieringConfigurations page minus ResponseMetadata: which KEYS are
    present is part of the claim (an unconfigured bucket omits the list key entirely)."""
    resp = s3.list_bucket_intelligent_tiering_configurations(Bucket=bucket, **kwargs)
    return {k: v for k, v in resp.items() if k != "ResponseMetadata"}


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
