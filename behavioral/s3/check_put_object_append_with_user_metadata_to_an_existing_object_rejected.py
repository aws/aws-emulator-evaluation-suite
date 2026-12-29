"""put-object-append-with-user-metadata-to-an-existing-object-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-object-append-with-user-metadata-to-an-existing-object-rejected"
GROUP = "directory-bucket-append"
SERVICES = ["s3"]

# One documented S3 Express One Zone Availability Zone ID per Region.
_ZONE_FOR_REGION = {
    "us-east-1": "use1-az5",
    "us-east-2": "use2-az2",
    "us-west-2": "usw2-az3",
    "eu-west-1": "euw1-az3",
}
_METADATA_ON_APPEND = (
    "InvalidArgument",
    "Cannot specify both a write offset value and user-defined object metadata for existing objects.",
)


def _undo(fn, *gone_codes: str):
    """Cleanup that runs ``fn()`` and raises on anything but the resource's not-found codes."""

    def _go() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _go


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``fn`` raises; returning normally is a failure."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code", ""), exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused and returned {answer!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """User metadata may ride on an offset-0 write that creates an object, but an append to an
    existing object that carries metadata is refused and leaves its bytes and metadata as they were.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutObject.html
    """
    zone = _ZONE_FOR_REGION.get(ctx.region)
    assert zone, f"no S3 Express One Zone Availability Zone ID listed for {ctx.region!r}"
    plain = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))
    s3 = ctx.client("s3")
    bucket = f"{ctx.unique_name('sim2real-meta').lower().replace('_', '-')}--{zone}--x-s3"
    plain.create_bucket(
        Bucket=bucket,
        CreateBucketConfiguration={
            "Location": {"Type": "AvailabilityZone", "Name": zone},
            "Bucket": {"DataRedundancy": "SingleAvailabilityZone", "Type": "Directory"},
        },
    )
    ctx.on_cleanup(_undo(lambda: plain.delete_bucket(Bucket=bucket), "NoSuchBucket"))

    key = "journal/day.csv"
    ctx.on_cleanup(_undo(lambda: s3.delete_object(Bucket=bucket, Key=key), "NoSuchKey"))
    opening = b"id,value\n"
    s3.put_object(Bucket=bucket, Key=key, Body=opening, WriteOffsetBytes=0,
                  Metadata={"source": "sensor-a"})
    first = s3.head_object(Bucket=bucket, Key=key)
    assert first["ContentLength"] == len(opening), (
        f"the offset-0 write stored {first['ContentLength']!r} bytes, expected {len(opening)}"
    )
    assert first.get("Metadata") == {"source": "sensor-a"}, (
        f"the offset-0 write stored metadata {first.get('Metadata')!r}"
    )

    row = b"1,42\n"
    got = _refused(lambda: s3.put_object(Bucket=bucket, Key=key, Body=row,
                                         WriteOffsetBytes=len(opening),
                                         Metadata={"source": "sensor-b"}))
    assert got == _METADATA_ON_APPEND, (
        f"an append carrying metadata gave {got!r}, expected {_METADATA_ON_APPEND!r}"
    )
    kept = s3.get_object(Bucket=bucket, Key=key)
    body = kept["Body"].read()
    assert body == opening, f"the refused append changed the bytes to {body!r}, expected {opening!r}"
    assert kept.get("Metadata") == {"source": "sensor-a"}, (
        f"the refused append changed the metadata to {kept.get('Metadata')!r}"
    )

    s3.put_object(Bucket=bucket, Key=key, Body=row, WriteOffsetBytes=len(opening))
    grown = s3.get_object(Bucket=bucket, Key=key)
    grown_body = grown["Body"].read()
    assert grown_body == opening + row, (
        f"the same append without metadata left {grown_body!r}, expected {opening + row!r}"
    )
    assert grown.get("Metadata") == {"source": "sensor-a"}, (
        f"the append without metadata left metadata {grown.get('Metadata')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
