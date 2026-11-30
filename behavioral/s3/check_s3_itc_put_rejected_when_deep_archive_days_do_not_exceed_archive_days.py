"""s3-itc-put-rejected-when-deep-archive-days-do-not-exceed-archive-days."""

from __future__ import annotations

from behavioral_harness import tags


CHECK = "s3-itc-put-rejected-when-deep-archive-days-do-not-exceed-archive-days"
GROUP = "itc-config-rejected"
SERVICES = ["s3"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DEEP_ARCHIVE_ACCESS tied with ARCHIVE_ACCESS at 200/200 days is InvalidAccessTier (400) with
    S3's own message and stores nothing; the control, 200 then 201, is accepted and reads back verbatim.
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-itc-neg-")
    control = {"Id": "ordered", "Status": "Enabled", "Tierings": [{"Days": 200, "AccessTier": "ARCHIVE_ACCESS"}, {"Days": 201, "AccessTier": "DEEP_ARCHIVE_ACCESS"}]}
    _put(s3, bucket, control)
    stored = s3.get_bucket_intelligent_tiering_configuration(
        Bucket=bucket, Id=control["Id"])["IntelligentTieringConfiguration"]
    assert stored == control, f"the positive control must be accepted and read back verbatim; got {stored!r}"

    bad = {"Id": "tied", "Status": "Enabled", "Tierings": [{"Days": 200, "AccessTier": "ARCHIVE_ACCESS"}, {"Days": 200, "AccessTier": "DEEP_ARCHIVE_ACCESS"}]}
    code, status, message = _error(lambda: s3.put_bucket_intelligent_tiering_configuration(
        Bucket=bucket, Id=bad["Id"], IntelligentTieringConfiguration=bad))
    assert code == "InvalidAccessTier", f"the refused document must be InvalidAccessTier; got {code!r}"
    assert status == 400, f"InvalidAccessTier must carry HTTP 400; got {status!r}"
    assert message == "Days specified in DEEP_ARCHIVE_ACCESS should be greater than days specified in ARCHIVE_ACCESS", (
        f"InvalidAccessTier for tied 200/200 days must carry S3's own message; got {message!r}"
    )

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
    """Delete every object version and delete marker, then the bucket; raise on any failure but NoSuchBucket.

    Intelligent-Tiering configurations are bucket sub-resources and go with the bucket, so they
    need no teardown of their own.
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
    """One ListBucketIntelligentTieringConfigurations page minus ResponseMetadata: which KEYS are
    present is part of the claim (an unconfigured bucket omits the list key entirely)."""
    resp = s3.list_bucket_intelligent_tiering_configurations(Bucket=bucket, **kwargs)
    return {k: v for k, v in resp.items() if k != "ResponseMetadata"}


def _error(fn) -> tuple[str, int, str]:
    """(code, HTTP status, message) fn() raises. Raises when the call SUCCEEDS: real AWS refuses it."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return (exc.response["Error"]["Code"], exc.response["ResponseMetadata"]["HTTPStatusCode"],
                exc.response["Error"].get("Message", ""))
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
