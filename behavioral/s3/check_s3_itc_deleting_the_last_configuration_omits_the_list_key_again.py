"""s3-itc-deleting-the-last-configuration-omits-the-list-key-again."""

from __future__ import annotations

import sys

from behavioral_harness import tags


CHECK = "s3-itc-deleting-the-last-configuration-omits-the-list-key-again"
GROUP = "itc-derivation"
SERVICES = ["s3"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Deleting a bucket's only Intelligent-Tiering configuration answers 204, the list key is gone
    again as on a never-configured bucket, and Get is NoSuchConfiguration.
    """
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-itc-del-")
    _put(s3, bucket, {"Id": "only", "Status": "Enabled",
                      "Tierings": [{"Days": 90, "AccessTier": "ARCHIVE_ACCESS"}]})
    before = _list_page(s3, bucket)
    assert len(before.get("IntelligentTieringConfigurationList") or []) == 1, (
        f"the configuration must be listed before it is deleted; got {before!r}"
    )
    status = s3.delete_bucket_intelligent_tiering_configuration(
        Bucket=bucket, Id="only")["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 204, f"DeleteBucketIntelligentTieringConfiguration must answer 204; got {status!r}"
    after = _list_page(s3, bucket)
    assert after == {"IsTruncated": False}, (
        f"after the last configuration is deleted the list key must be absent again; got {after!r}"
    )
    try:
        s3.get_bucket_intelligent_tiering_configuration(Bucket=bucket, Id="only")
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        message = exc.response["Error"].get("Message", "")
    else:
        raise AssertionError("the deleted configuration still resolves through Get")
    assert code == "NoSuchConfiguration", f"Get of the deleted Id must be NoSuchConfiguration; got {code!r}"
    assert message == "The specified configuration does not exist.", (
        f"NoSuchConfiguration must carry S3's own message; got {message!r}"
    )


def _new_bucket(ctx, s3, prefix: str) -> str:
    """Create a bucket in the client's region and register its teardown immediately."""
    bucket = ctx.unique_name(prefix)
    kwargs = {"Bucket": bucket}
    # us-east-1 is the one region where CreateBucketConfiguration must be omitted.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, bucket))
    return bucket


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket; raise unless NoSuchBucket.

    Intelligent-Tiering configurations are bucket sub-resources and go with the bucket.
    """
    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
    except Exception as exc:  # noqa: BLE001 - re-raised unless already gone
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not empty {bucket}: {exc}") from exc
    try:
        s3.delete_bucket(Bucket=bucket)
    except Exception as exc:  # noqa: BLE001
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not delete bucket {bucket}: {exc}") from exc


def _put(s3, bucket: str, config: dict) -> None:
    """PutBucketIntelligentTieringConfiguration with the query Id taken from the document."""
    s3.put_bucket_intelligent_tiering_configuration(
        Bucket=bucket, Id=config["Id"], IntelligentTieringConfiguration=config)


def _list_page(s3, bucket: str, **kwargs) -> dict:
    """One ListBucketIntelligentTieringConfigurations page minus ResponseMetadata; an unconfigured
    bucket omits the list key entirely."""
    resp = s3.list_bucket_intelligent_tiering_configurations(Bucket=bucket, **kwargs)
    return {k: v for k, v in resp.items() if k != "ResponseMetadata"}


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
