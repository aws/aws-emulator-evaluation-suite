"""sseinv-sse-kms-header-naming-a-missing-alias-rejected-and-no-object-created."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sseinv-sse-kms-header-naming-a-missing-alias-rejected-and-no-object-created"
GROUP = "default-encryption"
SERVICES = ["kms", "s3"]


@tags("axis:rejection", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A CreateMultipartUpload whose SSE-KMS header names a missing alias is rejected
    KMS.NotFoundException before any part is stored, leaving no multipart upload or object
    behind; the identical call under a real alias succeeds end to end.
    """
    s3 = ctx.client("s3")
    kms = ctx.client("kms")
    bucket = _make_bucket(ctx, ctx.unique_name("sim2real-sseinv-alias-"))
    key = _new_key(ctx, "sim2real sseinv alias control")
    alias_name = ctx.unique_name("sim2real-sseinv-")
    alias = "alias/" + alias_name
    kms.create_alias(AliasName=alias, TargetKeyId=key["KeyId"])
    ctx.on_cleanup(lambda: kms.delete_alias(AliasName=alias))

    missing_alias = alias + "-missing"
    code, message = _error_code(lambda: s3.create_multipart_upload(
        Bucket=bucket, Key="refused.txt",
        ServerSideEncryption="aws:kms", SSEKMSKeyId=missing_alias,
    ))
    assert (code, message) == (
        "KMS.NotFoundException",
        f"Alias arn:aws:kms:{ctx.region}:{ctx.account}:{missing_alias} is not found.",
    ), f"a header naming a missing alias must fail KMS.NotFoundException with that message, got {(code, message)!r}"

    uploads = s3.list_multipart_uploads(Bucket=bucket).get("Uploads") or []
    assert uploads == [], f"the refused CreateMultipartUpload left an in-progress upload behind: {uploads!r}"
    assert _list_keys(s3, bucket) == [], "the refused write left an object behind"

    # positive control: the identical call under the existing alias succeeds end to end and
    # resolves to its key's ARN
    created = s3.create_multipart_upload(Bucket=bucket, Key="accepted.txt",
                                          ServerSideEncryption="aws:kms", SSEKMSKeyId=alias)
    assert created.get("SSEKMSKeyId") == key["Arn"], (
        f"the control CreateMultipartUpload reported {created!r}"
    )
    upload_id = created["UploadId"]
    part = s3.upload_part(Bucket=bucket, Key="accepted.txt", UploadId=upload_id,
                           PartNumber=1, Body=b"y")
    s3.complete_multipart_upload(
        Bucket=bucket, Key="accepted.txt", UploadId=upload_id,
        MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": part["ETag"]}]},
    )
    head = s3.head_object(Bucket=bucket, Key="accepted.txt")
    assert head.get("SSEKMSKeyId") == key["Arn"], f"the control write reported {head!r}"
    listed = _list_keys(s3, bucket)
    assert listed == ["accepted.txt"], f"the bucket lists {listed!r}"


def _make_bucket(ctx, name: str, region: str | None = None) -> str:
    """Create a bucket in `region` (default: the target's) and register its teardown at once."""
    region = region or ctx.region
    s3 = ctx.client("s3", region=region)
    kwargs = {"Bucket": name}
    # us-east-1 literal: the one region whose CreateBucket must carry NO LocationConstraint
    if region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, name))
    return name


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket; a failed delete raises."""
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
    s3.delete_bucket(Bucket=bucket)


def _new_key(ctx, description: str) -> dict:
    """A symmetric customer-managed key; its teardown (7-day scheduled deletion) registered at once."""
    kms = ctx.client("kms")
    meta = kms.create_key(
        Description=description, Tags=[{"TagKey": "sim2real", "TagValue": CHECK}]
    )["KeyMetadata"]

    def _drop(key_id=meta["KeyId"]) -> None:
        try:
            kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
        except ClientError as exc:
            if "pending deletion" not in str(exc).lower():
                raise

    ctx.on_cleanup(_drop)
    return meta


def _list_keys(s3, bucket: str) -> list[str]:
    """Every key, paginated."""
    keys: list[str] = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys.extend(o["Key"] for o in page.get("Contents") or [])
    return sorted(keys)


def _error_code(fn) -> tuple[str, str]:
    """The (code, message) fn() raises. Raises when the call SUCCEEDS: real AWS rejects it."""
    try:
        result = fn()
    except ClientError as exc:
        error = exc.response["Error"]
        return error["Code"], error.get("Message", "")
    raise AssertionError(f"the call succeeded; real AWS rejects it, got {result!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
