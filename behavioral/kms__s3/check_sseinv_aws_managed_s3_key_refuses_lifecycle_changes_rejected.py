"""sseinv-aws-managed-s3-key-refuses-lifecycle-changes-rejected."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "sseinv-aws-managed-s3-key-refuses-lifecycle-changes-rejected"
GROUP = "aws-managed-key"
SERVICES = ["kms", "s3"]


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """The AWS-managed key behind an aws:kms bucket default can be described and its rotation read,
    but DisableKey and ScheduleKeyDeletion are AccessDeniedException and the key stays Enabled.
    """
    s3 = ctx.client("s3")
    kms = ctx.client("kms")
    bucket = _make_bucket(ctx, ctx.unique_name("sim2real-sseinv-mgd-"))
    _set_default(s3, bucket, "aws:kms")
    s3.put_object(Bucket=bucket, Key="o.txt", Body=b"x")
    key_arn = s3.head_object(Bucket=bucket, Key="o.txt").get("SSEKMSKeyId", "")
    assert ":key/" in key_arn, f"the object names no key ARN: {key_arn!r}"

    # Positive control: the read side of the key is open to the account.
    meta = kms.describe_key(KeyId=key_arn)["KeyMetadata"]
    assert meta["KeyManager"] == "AWS", f"the object's key is not AWS-managed: {meta!r}"
    kms.get_key_rotation_status(KeyId=key_arn)

    caller = ctx.client("sts").get_caller_identity()["Arn"]

    def _denied(action: str) -> str:
        return (f"User: {caller} is not authorized to perform: kms:{action} on resource: "
                f"{key_arn} because no resource-based policy allows the kms:{action} action")

    code, msg = _error(lambda: kms.schedule_key_deletion(KeyId=key_arn, PendingWindowInDays=7))
    assert code == "AccessDeniedException", (
        f"ScheduleKeyDeletion on the AWS-managed S3 key must be AccessDeniedException, got {code!r}"
    )
    assert msg == _denied("ScheduleKeyDeletion"), f"ScheduleKeyDeletion refusal message: {msg!r}"
    code, msg = _error(lambda: kms.disable_key(KeyId=key_arn))
    assert code == "AccessDeniedException", (
        f"DisableKey on the AWS-managed S3 key must be AccessDeniedException, got {code!r}"
    )
    assert msg == _denied("DisableKey"), f"DisableKey refusal message: {msg!r}"
    after = kms.describe_key(KeyId=key_arn)["KeyMetadata"]
    assert after["KeyState"] == "Enabled" and after.get("DeletionDate") is None, (
        f"the refused calls changed the key: {after!r}"
    )


def _make_bucket(ctx, name: str, region: str | None = None) -> str:
    """Create a bucket in `region` (default: the target's) and register its teardown at once."""
    region = region or ctx.region
    s3 = ctx.client("s3", region=region)
    kwargs = {"Bucket": name}
    # us-east-1 is the one region whose CreateBucket must carry NO LocationConstraint.
    if region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, name))
    return name


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket; a failure raises."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
        if objs:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
    s3.delete_bucket(Bucket=bucket)


def _set_default(s3, bucket: str, algorithm: str, key_id: str | None = None,
                 bucket_key: bool | None = None) -> None:
    by_default = {"SSEAlgorithm": algorithm}
    if key_id is not None:
        by_default["KMSMasterKeyID"] = key_id
    rule = {"ApplyServerSideEncryptionByDefault": by_default}
    if bucket_key is not None:
        rule["BucketKeyEnabled"] = bucket_key
    s3.put_bucket_encryption(Bucket=bucket,
                             ServerSideEncryptionConfiguration={"Rules": [rule]})


def _error(fn) -> tuple[str, str]:
    """(code, message) of the error fn() raises. Raises when the call SUCCEEDS: real AWS rejects it."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
