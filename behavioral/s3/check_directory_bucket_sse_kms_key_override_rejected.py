"""directory-bucket-sse-kms-key-override-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "directory-bucket-sse-kms-key-override-rejected"
GROUP = "directory-bucket"
SERVICES = ["s3"]

_OVERRIDE_MESSAGE = (
    "After an AWS KMS key has been specified for default encryption on a directory bucket, "
    "you can\u2019t change the bucket\u2019s default encryption to use a different KMS key"
)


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


def _bucket_api(ctx):
    """A client for bucket-level calls on a directory bucket, which take no Express session."""
    return ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))


def _new_key(ctx, kms, label: str) -> str:
    """A symmetric key of the check's own, scheduled for deletion when the check ends."""
    arn = kms.create_key(
        Description=f"sim2real directory bucket {label} key",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]

    def retire(key=arn) -> None:
        try:
            _schedule_key_deletion(kms, KeyId=key, PendingWindowInDays=7)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    _on_cleanup(ctx, retire)
    return arn


def _empty_and_delete(ctx, bucket: str) -> None:
    """Remove every object of the directory bucket, then the bucket; only NoSuchBucket means gone."""
    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        _bucket_api(ctx).delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _directory_bucket(ctx) -> str:
    """Create a directory bucket in the first zone of the region that hosts one."""
    zones = ctx.client("ec2").describe_availability_zones(
        Filters=[{"Name": "zone-type", "Values": ["availability-zone"]},
                 {"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
    stem = ctx.unique_name("sim2real-xkms-").lower()
    refused = {}
    for zone_id in sorted(z["ZoneId"] for z in zones):
        name = f"{stem}--{zone_id}--x-s3"
        try:
            _bucket_api(ctx).create_bucket(
                Bucket=name,
                CreateBucketConfiguration={
                    "Location": {"Type": "AvailabilityZone", "Name": zone_id},
                    "Bucket": {"Type": "Directory", "DataRedundancy": "SingleAvailabilityZone"}},
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidBucketName":
                raise
            refused[zone_id] = exc.response["Error"].get("Message")
            continue
        _on_cleanup(ctx, lambda b=name: _empty_and_delete(ctx, b))
        return name
    raise AssertionError(f"no zone of {ctx.region} accepted a directory bucket: {refused!r}")


def _sse(key_arn: str) -> dict:
    return {"Rules": [{"ApplyServerSideEncryptionByDefault": {
        "SSEAlgorithm": "aws:kms", "KMSMasterKeyID": key_arn}, "BucketKeyEnabled": True}]}


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises naming its response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """Once a directory bucket's SSE-KMS default names a customer managed key, a default naming
    another key is refused; the first key keeps encrypting new objects and can be set again.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-express-UsingKMSEncryption.html
    """
    _FAILED_TEARDOWNS.clear()
    kms = ctx.client("kms")
    first = _new_key(ctx, kms, "first")
    second = _new_key(ctx, kms, "second")
    bucket = _directory_bucket(ctx)
    control = _bucket_api(ctx)
    s3 = ctx.client("s3")

    control.put_bucket_encryption(Bucket=bucket, ServerSideEncryptionConfiguration=_sse(first))

    got = _refusal(lambda: control.put_bucket_encryption(
        Bucket=bucket, ServerSideEncryptionConfiguration=_sse(second)))
    want = ("InvalidRequest", _OVERRIDE_MESSAGE)
    assert got == want, f"switching the bucket's key gave {got!r}, expected {want!r}"

    rule = control.get_bucket_encryption(Bucket=bucket)[
        "ServerSideEncryptionConfiguration"]["Rules"][0]["ApplyServerSideEncryptionByDefault"]
    assert rule.get("KMSMasterKeyID") == first, (
        f"after the refusal the default key is {'the second key' if rule.get('KMSMasterKeyID') == second else rule.get('KMSMasterKeyID')!r}, expected the first key"
    )
    s3.put_object(Bucket=bucket, Key="ledger/after-refusal.txt", Body=b"entry")
    head = s3.head_object(Bucket=bucket, Key="ledger/after-refusal.txt")
    assert (head.get("ServerSideEncryption"), head.get("SSEKMSKeyId")) == ("aws:kms", first), (
        f"a new object reports {head.get('ServerSideEncryption')!r} under "
        f"{'the first key' if head.get('SSEKMSKeyId') == first else 'another key'}"
    )

    control.put_bucket_encryption(Bucket=bucket, ServerSideEncryptionConfiguration=_sse(first))
    again = control.get_bucket_encryption(Bucket=bucket)[
        "ServerSideEncryptionConfiguration"]["Rules"][0]["ApplyServerSideEncryptionByDefault"]
    assert again.get("KMSMasterKeyID") == first, "re-applying the first key did not keep it"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
