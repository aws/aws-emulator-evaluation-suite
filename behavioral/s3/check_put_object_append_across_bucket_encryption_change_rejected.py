"""put-object-append-across-bucket-encryption-change-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-object-append-across-bucket-encryption-change-rejected"
GROUP = "directory-buckets"
SERVICES = ["s3"]

_MISMATCH = (
    400,
    "EncryptionTypeMismatch",
    "The existing object was created with a different encryption type. Subsequent write requests "
    "must include the appropriate encryption parameters in the request or while creating the "
    "session.",
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on ``not_found`` codes and raises otherwise."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(HTTP status, code, message) of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return (exc.response["ResponseMetadata"]["HTTPStatusCode"], err.get("Code"),
                err.get("Message"))
    raise AssertionError(f"the append was expected to be refused but returned {result!r}")


def _drop_bucket(control, bucket):
    """Delete the directory bucket, then poll HeadBucket a bounded number of times until it no
    longer finds it, so the key it used is scheduled for deletion only after it is gone."""
    control.delete_bucket(Bucket=bucket)
    for _ in range(30):
        try:
            control.head_bucket(Bucket=bucket)
        except ClientError as exc:
            # HeadBucket carries no error body, so its not-found code is the bare status.
            if exc.response["Error"]["Code"] == "404":
                return
            raise
        time.sleep(2)


def _set_default(control, bucket, rule):
    control.put_bucket_encryption(Bucket=bucket, ServerSideEncryptionConfiguration={"Rules": [
        {"ApplyServerSideEncryptionByDefault": rule, "BucketKeyEnabled": True}]})


def _body(s3, bucket, key):
    return s3.get_object(Bucket=bucket, Key=key)["Body"].read()


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An append to a directory-bucket object is refused with EncryptionTypeMismatch when the
    session's default encryption differs from the object's, and leaves the object unchanged.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutObject.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-express-specifying-kms-encryption.html
    """
    control = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))
    kms = ctx.client("kms")
    ec2 = ctx.client("ec2")

    # Registered first so it runs last, after the bucket using the key is confirmed gone.
    key_arn = kms.create_key(
        Description="sim2real directory bucket default encryption",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(lambda: kms.schedule_key_deletion(KeyId=key_arn, PendingWindowInDays=7))

    zones = sorted(z["ZoneId"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    base = ctx.unique_name("sim2real-behav-etm-")
    bucket, refused = None, []
    for zone in zones:
        name = f"{base}--{zone}--x-s3"
        try:
            control.create_bucket(Bucket=name, CreateBucketConfiguration={
                "Location": {"Type": "AvailabilityZone", "Name": zone},
                "Bucket": {"Type": "Directory", "DataRedundancy": "SingleAvailabilityZone"},
            })
        except ClientError as exc:
            refused.append((zone, exc.response["Error"]["Code"]))
            continue
        bucket = name
        break
    assert bucket, f"no available zone of the region accepted a directory bucket: {refused!r}"
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(control, bucket), "NoSuchBucket"))

    # Each client opens its own session, which carries the bucket default at its creation.
    s3_session = ctx.client("s3")
    old, new = "log/before.txt", "log/after.txt"
    first = s3_session.put_object(Bucket=bucket, Key=old, Body=b"alpha\n")
    ctx.on_cleanup(_teardown(lambda: s3_session.delete_object(Bucket=bucket, Key=old), "NoSuchKey"))
    assert first.get("ServerSideEncryption") == "AES256", f"the first object reported {first!r}"
    grown = s3_session.put_object(Bucket=bucket, Key=old, Body=b"beta\n", WriteOffsetBytes=6)
    assert grown.get("Size") == 11, f"the matching append reported size {grown.get('Size')!r}"

    _set_default(control, bucket, {"SSEAlgorithm": "aws:kms", "KMSMasterKeyID": key_arn})
    kms_session = ctx.client("s3", config=Config(retries={"max_attempts": 4, "mode": "standard"}))
    made = kms_session.put_object(Bucket=bucket, Key=new, Body=b"gamma\n")
    ctx.on_cleanup(_teardown(lambda: kms_session.delete_object(Bucket=bucket, Key=new), "NoSuchKey"))
    assert (made.get("ServerSideEncryption"), made.get("SSEKMSKeyId")) == ("aws:kms", key_arn), (
        f"an object written after the switch reported {made.get('ServerSideEncryption')!r} with "
        f"{'the bucket key' if made.get('SSEKMSKeyId') == key_arn else 'another key'}")
    kms_session.put_object(Bucket=bucket, Key=new, Body=b"delta\n", WriteOffsetBytes=6)

    got = _refusal(lambda: kms_session.put_object(
        Bucket=bucket, Key=old, Body=b"omega\n", WriteOffsetBytes=11))
    assert got == _MISMATCH, f"appending under SSE-KMS to an SSE-S3 object gave {got!r}"
    head = kms_session.head_object(Bucket=bucket, Key=old)
    assert (head["ContentLength"], head.get("ServerSideEncryption")) == (11, "AES256"), (
        f"the refused append changed the object: {head['ContentLength']!r} bytes, "
        f"{head.get('ServerSideEncryption')!r}")

    # Back to SSE-S3: the identical append succeeds, and now the SSE-KMS object refuses one.
    _set_default(control, bucket, {"SSEAlgorithm": "AES256"})
    s3_again = ctx.client("s3", config=Config(retries={"max_attempts": 5, "mode": "standard"}))
    s3_again.put_object(Bucket=bucket, Key=old, Body=b"omega\n", WriteOffsetBytes=11)
    flipped = _refusal(lambda: s3_again.put_object(
        Bucket=bucket, Key=new, Body=b"omega\n", WriteOffsetBytes=12))
    assert flipped == _MISMATCH, f"appending under SSE-S3 to an SSE-KMS object gave {flipped!r}"

    content = _body(s3_again, bucket, old)
    assert content == b"alpha\nbeta\nomega\n", f"the SSE-S3 object holds {content!r}"
    # An SSE-S3 session cannot read an SSE-KMS object, so the KMS session reads it.
    content = _body(kms_session, bucket, new)
    assert content == b"gamma\ndelta\n", f"the SSE-KMS object holds {content!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
