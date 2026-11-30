"""s3-itc-restore-rejected-for-an-object-in-the-frequent-access-tier."""

from __future__ import annotations

import sys

from behavioral_harness import tags


CHECK = "s3-itc-restore-rejected-for-an-object-in-the-frequent-access-tier"
GROUP = "itc-object-storage-class-rejected"
SERVICES = ["s3"]


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """RestoreObject on a non-archived Intelligent-Tiering object is InvalidObjectState (403).
    Only archive-tier objects can be restored; the refused object stays INTELLIGENT_TIERING with no
    Restore header.
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-itc-rst-")
    s3.put_object(Bucket=bucket, Key="documents/hot.txt", Body=b"hot",
                  StorageClass="INTELLIGENT_TIERING")
    control = s3.get_object(Bucket=bucket, Key="documents/hot.txt")["Body"].read()
    assert control == b"hot", f"the positive control read must return the bytes; got {control!r}"

    code, status, message = _error(lambda: s3.restore_object(
        Bucket=bucket, Key="documents/hot.txt", RestoreRequest={"Days": 1}))
    assert code == "InvalidObjectState", (
        f"restoring a non-archived Intelligent-Tiering object must be InvalidObjectState; got {code!r}"
    )
    assert status == 403, f"InvalidObjectState must carry HTTP 403; got {status!r}"
    assert message == "Restore is not allowed for the object's current storage class", (
        f"InvalidObjectState must carry S3's own message; got {message!r}"
    )
    head = s3.head_object(Bucket=bucket, Key="documents/hot.txt")
    assert "Restore" not in head and head.get("StorageClass") == "INTELLIGENT_TIERING", (
        f"a refused restore must leave the object unchanged; Head reports Restore={head.get('Restore')!r}, "
        f"StorageClass={head.get('StorageClass')!r}"
    )


def _new_bucket(ctx, s3, prefix: str) -> str:
    """Create a bucket in ctx.region and register its teardown immediately."""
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
