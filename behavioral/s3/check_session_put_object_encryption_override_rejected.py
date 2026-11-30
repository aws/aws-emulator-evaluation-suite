"""session-put-object-encryption-override-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "session-put-object-encryption-override-rejected"
GROUP = "directory-buckets"
SERVICES = ["s3"]

# Zone IDs are physical and the same in every account; S3 Express One Zone serves these.
_EXPRESS_ZONES = {
    "us-east-1": ["use1-az4", "use1-az5", "use1-az6"],
    "us-east-2": ["use2-az1", "use2-az2"],
    "us-west-2": ["usw2-az1", "usw2-az3", "usw2-az4"],
    "eu-west-1": ["euw1-az1", "euw1-az3"],
    "eu-central-1": ["euc1-az1", "euc1-az2"],
    "ap-northeast-1": ["apne1-az1", "apne1-az4"],
}


_FAILED_TEARDOWNS: list = []


def _on_cleanup(ctx, fn):
    """Register a teardown; a failing one is noted, so no key it may still use is scheduled for deletion."""

    def teardown():
        try:
            fn()
        except Exception:
            _FAILED_TEARDOWNS.append(fn)
            raise

    ctx.on_cleanup(teardown)


def _schedule_key_deletion(kms, **kwargs):
    """Schedule a key's deletion unless a teardown before it failed and may have left a resource using the key."""
    if _FAILED_TEARDOWNS:
        raise RuntimeError(
            f"{len(_FAILED_TEARDOWNS)} teardown(s) failed before this key's deletion; the key stays enabled"
        )
    return kms.schedule_key_deletion(**kwargs)


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    out.pop("ResponseMetadata", None)
    raise AssertionError(f"the call was accepted, answering {out!r}")


def _own_key(ctx, kms):
    """A symmetric customer managed key, scheduled for deletion after everything else is gone."""
    key = kms.create_key(
        Description="sim2real directory bucket object encryption",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]

    def _retire():
        try:
            _schedule_key_deletion(kms, KeyId=key, PendingWindowInDays=7)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    _on_cleanup(ctx, _retire)
    return key


def _empty_then_delete(control, data, bucket):
    for page in data.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for item in page.get("Contents", []):
            data.delete_object(Bucket=bucket, Key=item["Key"])
    try:
        control.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _directory_bucket(ctx, control, data):
    zones = _EXPRESS_ZONES.get(ctx.region)
    assert zones, f"no S3 Express One Zone zone IDs listed for {ctx.region!r}"
    stem = ctx.unique_name("sim2real-putenc-")
    errors = []
    for zone in zones:
        bucket = f"{stem}--{zone}--x-s3"
        try:
            control.create_bucket(
                Bucket=bucket,
                CreateBucketConfiguration={
                    "Location": {"Type": "AvailabilityZone", "Name": zone},
                    "Bucket": {"Type": "Directory", "DataRedundancy": "SingleAvailabilityZone"},
                },
            )
        except ClientError as exc:
            errors.append(f"{zone}: {exc.response['Error']['Code']}")
            continue
        _on_cleanup(ctx, lambda b=bucket: _empty_then_delete(control, data, b))
        return bucket
    raise AssertionError(f"no directory bucket could be created: {errors!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """In a directory bucket whose default is SSE-S3, a PutObject asking for SSE-KMS is refused and
    stores nothing, while the same PutObject with the matching AES256 header is stored as SSE-S3.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-express-specifying-kms-encryption.html
    """
    _FAILED_TEARDOWNS.clear()
    kms = ctx.client("kms")
    control = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))
    data = ctx.client("s3")
    key = _own_key(ctx, kms)
    bucket = _directory_bucket(ctx, control, data)
    name, payload = "override/report.csv", b"id,total\n1,42\n"

    got = _refusal(lambda: data.put_object(
        Bucket=bucket, Key=name, Body=payload,
        ServerSideEncryption="aws:kms", SSEKMSKeyId=key))
    assert got == (
        "InvalidRequest",
        "Session was created with ServerSideEncryption as AES256 but request header specifies "
        "SSE-KMS.",
    ), f"the SSE-KMS PutObject answered {got!r}"

    absent = _refusal(lambda: data.head_object(Bucket=bucket, Key=name))
    assert absent == ("404", "Not Found"), f"after the refused PutObject a HeadObject answered {absent!r}"
    listed = [o["Key"] for o in data.list_objects_v2(Bucket=bucket).get("Contents", [])]
    assert listed == [], f"after the refused PutObject the bucket lists {listed!r}"

    stored = data.put_object(Bucket=bucket, Key=name, Body=payload, ServerSideEncryption="AES256")
    assert stored.get("ServerSideEncryption") == "AES256", (
        f"the matching PutObject reported {stored.get('ServerSideEncryption')!r}"
    )
    read = data.get_object(Bucket=bucket, Key=name)
    assert read["Body"].read() == payload, "the stored object does not hold the bytes written"
    assert read.get("ServerSideEncryption") == "AES256", (
        f"the stored object reads back as {read.get('ServerSideEncryption')!r}"
    )
    assert "SSEKMSKeyId" not in read, "the stored object names a KMS key"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
