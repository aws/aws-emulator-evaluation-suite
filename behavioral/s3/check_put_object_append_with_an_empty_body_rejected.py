"""put-object-append-with-an-empty-body-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-object-append-with-an-empty-body-rejected"
GROUP = "directory-bucket-append"
SERVICES = ["s3"]

# One documented S3 Express One Zone Availability Zone ID per Region.
_EXPRESS_ZONE = {
    "us-east-1": "use1-az4",
    "us-east-2": "use2-az1",
    "us-west-2": "usw2-az1",
    "ap-northeast-1": "apne1-az4",
    "eu-west-1": "euw1-az1",
}
_EMPTY_APPEND = (
    "InvalidArgument",
    "Request body cannot be empty when 'write offset' is specified",
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _status(s3, bucket: str, key: str):
    """HeadObject's ContentLength for ``key``, or the HTTP status of the refusal."""
    try:
        return s3.head_object(Bucket=bucket, Key=key)["ContentLength"]
    except ClientError as exc:
        return exc.response["ResponseMetadata"]["HTTPStatusCode"]


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An append to a directory-bucket object with an empty body is refused and changes nothing,
    while a non-empty append at that offset grows it; an empty offset-0 write to a new key creates it.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutObject.html
    """
    zone = _EXPRESS_ZONE.get(ctx.region)
    assert zone, f"no S3 Express One Zone Availability Zone ID listed for {ctx.region!r}"
    control = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))
    s3 = ctx.client("s3")
    bucket = f"{ctx.unique_name('sim2real-apnd').lower().replace('_', '-')}--{zone}--x-s3"
    control.create_bucket(
        Bucket=bucket,
        CreateBucketConfiguration={
            "Location": {"Type": "AvailabilityZone", "Name": zone},
            "Bucket": {"DataRedundancy": "SingleAvailabilityZone", "Type": "Directory"},
        },
    )
    ctx.on_cleanup(_teardown(lambda: control.delete_bucket(Bucket=bucket), "NoSuchBucket"))

    key, fresh = "log/segment.txt", "log/never-written.txt"
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=fresh), "NoSuchKey"))
    head = b"first line\n"
    s3.put_object(Bucket=bucket, Key=key, Body=head)
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=key), "NoSuchKey"))

    tail = b"second line\n"
    s3.put_object(Bucket=bucket, Key=key, Body=tail, WriteOffsetBytes=len(head))
    grown = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    assert grown == head + tail, f"the append left the object as {grown!r}, expected {head + tail!r}"

    got = _refusal(lambda: s3.put_object(Bucket=bucket, Key=key, Body=b"",
                                         WriteOffsetBytes=len(grown)))
    assert got == _EMPTY_APPEND, f"an empty append gave {got!r}, expected {_EMPTY_APPEND!r}"
    after = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    assert after == grown, f"the refused append changed the object to {after!r}, expected {grown!r}"

    # With no object under the key, an empty offset-0 write is a create, not an append.
    status = _status(s3, bucket, fresh)
    assert status == 404, f"the unwritten key answered HeadObject with {status!r}, not 404"
    s3.put_object(Bucket=bucket, Key=fresh, Body=b"", WriteOffsetBytes=0)
    size = _status(s3, bucket, fresh)
    assert size == 0, f"the empty offset-0 create left HeadObject answering {size!r}, not size 0"

    last = b"third line\n"
    s3.put_object(Bucket=bucket, Key=key, Body=last, WriteOffsetBytes=len(grown))
    final = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    assert final == grown + last, (
        f"an append after the refusal left {final!r}, expected {grown + last!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
