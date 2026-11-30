"""create-session-encryption-override-of-bucket-default-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-session-encryption-override-of-bucket-default-rejected"
GROUP = "encryption"
SERVICES = ["s3"]


def _plain(ctx):
    """S3 client for directory-bucket calls served without an S3 Express session."""
    return ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded and returned {out!r}")


def _new_directory_bucket(ctx) -> str:
    """A directory bucket in the first zone of the Region that hosts one; deleted with its objects."""
    zones = ctx.client("ec2").describe_availability_zones(
        Filters=[
            {"Name": "zone-type", "Values": ["availability-zone"]},
            {"Name": "state", "Values": ["available"]},
        ]
    )["AvailabilityZones"]
    zone_ids = sorted(z["ZoneId"] for z in zones)
    assert zone_ids, "the Region reported no available Availability Zone ids"
    plain = _plain(ctx)
    stem = ctx.unique_name("sim2real-sessenc").lower()
    refused = {}
    for zone_id in zone_ids:
        name = f"{stem}--{zone_id}--x-s3"
        try:
            plain.create_bucket(
                Bucket=name,
                CreateBucketConfiguration={
                    "Location": {"Type": "AvailabilityZone", "Name": zone_id},
                    "Bucket": {"Type": "Directory", "DataRedundancy": "SingleAvailabilityZone"},
                },
            )
        except ClientError as exc:
            refused[zone_id] = exc.response.get("Error", {}).get("Code")
            continue
        ctx.on_cleanup(lambda b=name: _drop_bucket(ctx, b))
        return name
    raise AssertionError(f"no zone accepted a directory bucket; refusals by zone: {refused!r}")


def _drop_bucket(ctx, bucket: str) -> None:
    """Delete every object, then the bucket; only NoSuchBucket means it is already gone."""
    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        _plain(ctx).delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """CreateSession naming an encryption other than the bucket's SSE-S3 default is refused,
    while one naming AES256 succeeds and objects written in a session stay AES256."""
    s3 = ctx.client("s3")
    plain = _plain(ctx)
    bucket = _new_directory_bucket(ctx)

    control = plain.create_session(Bucket=bucket, ServerSideEncryption="AES256")
    assert control.get("ServerSideEncryption") == "AES256", (
        f"CreateSession naming AES256 reported {control.get('ServerSideEncryption')!r}"
    )

    got = _refusal(lambda: plain.create_session(Bucket=bucket, ServerSideEncryption="aws:kms"))
    expected = (
        "InvalidRequest",
        "Default Server Side Encryption of Bucket does not specify KMS but request header "
        "specifies KMS.",
    )
    assert got == expected, f"CreateSession naming aws:kms: expected {expected!r}, got {got!r}"

    # The refused override leaves the bucket default as it was.
    rules = plain.get_bucket_encryption(Bucket=bucket)[
        "ServerSideEncryptionConfiguration"]["Rules"]
    algorithms = [r["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"] for r in rules]
    assert algorithms == ["AES256"], f"bucket default encryption became {algorithms!r}"

    # A session the SDK opens from the bucket default still writes SSE-S3 objects.
    key = "session-written.txt"
    body = b"written through a session that follows the bucket default"
    put = s3.put_object(Bucket=bucket, Key=key, Body=body)
    assert put.get("ServerSideEncryption") == "AES256", (
        f"PutObject reported {put.get('ServerSideEncryption')!r}, expected 'AES256'"
    )
    head = s3.head_object(Bucket=bucket, Key=key)
    assert head.get("ServerSideEncryption") == "AES256", (
        f"HeadObject reported {head.get('ServerSideEncryption')!r}, expected 'AES256'"
    )
    assert head["ContentLength"] == len(body), (
        f"HeadObject ContentLength {head['ContentLength']!r}, expected {len(body)}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
