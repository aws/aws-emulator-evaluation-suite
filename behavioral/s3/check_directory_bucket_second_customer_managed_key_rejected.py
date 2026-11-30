"""directory-bucket-second-customer-managed-key-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'directory-bucket-second-customer-managed-key-rejected'
GROUP = 'directory-bucket-encryption'
SERVICES = ['s3']

_NO_CHANGE = (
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


def _control(ctx):
    """Client for bucket-level calls on a directory bucket, which take no S3 Express session."""
    return ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises, quoting the response."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused but succeeded: {answer!r}")


def _teardown(undo, *gone: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


def _new_key(ctx, kms, purpose: str) -> str:
    """A symmetric customer managed key, scheduled for deletion once everything after it is gone."""
    arn = kms.create_key(
        Description=f"sim2real directory bucket {purpose} key",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    _on_cleanup(ctx, _teardown(
        lambda k=arn: _schedule_key_deletion(kms, KeyId=k, PendingWindowInDays=7),
        "NotFoundException"))
    return arn


def _zone_bucket(ctx, s3, control) -> str:
    """Create a directory bucket in the first available zone that takes one; register its delete."""
    zones = ctx.client("ec2").describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
    base = ctx.unique_name("sim2real-dbkey-").lower()[:36]
    refused = []
    for zone_id in sorted(z["ZoneId"] for z in zones):
        name = f"{base}--{zone_id}--x-s3"
        try:
            control.create_bucket(
                Bucket=name,
                CreateBucketConfiguration={
                    "Location": {"Type": "AvailabilityZone", "Name": zone_id},
                    "Bucket": {"Type": "Directory", "DataRedundancy": "SingleAvailabilityZone"},
                },
            )
        except ClientError as exc:
            refused.append((zone_id, exc.response["Error"]["Code"]))
            continue

        def _drop(b=name) -> None:
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=b):
                for item in page.get("Contents", []):
                    s3.delete_object(Bucket=b, Key=item["Key"])
            control.delete_bucket(Bucket=b)

        _on_cleanup(ctx, _teardown(_drop, "NoSuchBucket"))
        return name
    raise AssertionError(f"no zone of {ctx.region} accepted a directory bucket: {refused!r}")


def _set_key(control, bucket: str, key_arn: str):
    return control.put_bucket_encryption(
        Bucket=bucket,
        ServerSideEncryptionConfiguration={
            "Rules": [{"ApplyServerSideEncryptionByDefault": {
                "SSEAlgorithm": "aws:kms", "KMSMasterKeyID": key_arn},
                # Directory buckets require S3 Bucket Keys with SSE-KMS.
                "BucketKeyEnabled": True}]
        },
    )


def _stored(control, bucket: str) -> dict:
    rules = control.get_bucket_encryption(Bucket=bucket)["ServerSideEncryptionConfiguration"]["Rules"]
    assert len(rules) == 1, f"a directory bucket holds one default encryption rule, read {rules!r}"
    return rules[0]["ApplyServerSideEncryptionByDefault"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """Once a directory bucket's SSE-KMS default names a customer managed key, naming a different
    key is refused: the bucket keeps its one key, and re-sending the same key is accepted.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-express-specifying-kms-encryption.html
    """
    _FAILED_TEARDOWNS.clear()
    s3 = ctx.client("s3")
    control = _control(ctx)
    kms = ctx.client("kms")

    first = _new_key(ctx, kms, "first")
    second = _new_key(ctx, kms, "second")
    bucket = _zone_bucket(ctx, s3, control)

    _set_key(control, bucket, first)
    assert _stored(control, bucket) == {"SSEAlgorithm": "aws:kms", "KMSMasterKeyID": first}, (
        f"the first key must be stored as named; read {_stored(control, bucket)!r}"
    )
    s3.put_object(Bucket=bucket, Key="one.txt", Body=b"under the first key")

    got = _refusal(lambda: _set_key(control, bucket, second))
    assert got == ("InvalidRequest", _NO_CHANGE), f"switching to a second customer managed key gave {got!r}"

    kept = _stored(control, bucket)
    assert kept == {"SSEAlgorithm": "aws:kms", "KMSMasterKeyID": first}, (
        f"the refused change must leave the first key as the default; read {kept!r}"
    )
    s3.put_object(Bucket=bucket, Key="two.txt", Body=b"written after the refusal")
    for key in ("one.txt", "two.txt"):
        head = s3.head_object(Bucket=bucket, Key=key)
        assert (head.get("ServerSideEncryption"), head.get("SSEKMSKeyId") == first) == ("aws:kms", True), (
            f"{key} must be encrypted under the first key; HeadObject reported "
            f"{head.get('ServerSideEncryption')!r}, first key: {head.get('SSEKMSKeyId') == first!r}, "
            f"second key: {head.get('SSEKMSKeyId') == second!r}"
        )

    _set_key(control, bucket, first)
    assert _stored(control, bucket) == {"SSEAlgorithm": "aws:kms", "KMSMasterKeyID": first}, (
        f"re-sending the bucket's own key must be accepted and kept; read {_stored(control, bucket)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
