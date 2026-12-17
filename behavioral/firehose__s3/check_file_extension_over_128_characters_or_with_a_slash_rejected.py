"""file-extension-over-128-characters-or-with-a-slash-rejected."""
from __future__ import annotations

import gzip
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "file-extension-over-128-characters-or-with-a-slash-rejected"
GROUP = "delivery-format"
SERVICES = ["firehose", "s3"]

# A stream deletes in the background; the run deletes it in-band and cleanup only backs that up.
_CLEANUP_WAIT_S = 45.0
_DELETE_WAIT_S = 240.0

# FileExtension counts the leading period: 128 characters is the documented maximum.
_EXT_AT_LIMIT = "." + "x" * 127
_EXT_OVER_LIMIT = "." + "x" * 128
_EXT_WITH_SLASH = ".part/two"
_LENGTH_MESSAGE = (
    "1 validation error detected: Value at 'extendedS3DestinationConfiguration.fileExtension' "
    "failed to satisfy constraint: Member must have length less than or equal to 128"
)
_PATTERN_MESSAGE = (
    "1 validation error detected: Value at 'extendedS3DestinationConfiguration.fileExtension' "
    "failed to satisfy constraint: Member must satisfy regular expression pattern: "
    "^(|\\.[0-9a-z!\\-_.*'()]+)$"
)
_PAYLOAD = b'{"reading": 128, "unit": "chars"}\n'


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; a success raises instead."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but succeeded: {got!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object, then the bucket; a late delivery is removed on the next round."""
    for attempt in range(8):
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        try:
            s3.delete_bucket(Bucket=bucket)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NoSuchBucket":
                return
            if code != "BucketNotEmpty" or attempt == 7:
                raise
        time.sleep(min(2 ** attempt, 8))


def _delete_stream(firehose, name: str, budget_s: float) -> None:
    """Delete the stream and wait until it is gone, so its role and bucket outlive it."""
    try:
        firehose.delete_delivery_stream(DeliveryStreamName=name, AllowForceDelete=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        try:
            firehose.describe_delivery_stream(DeliveryStreamName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"stream {name!r} still described {budget_s:.0f} s after its delete")


def _writer_role(ctx, iam, bucket: str) -> str:
    """A role the delivery service assumes to write objects into ``bucket``."""
    name = ctx.unique_name("sim2real-xsvc-fhext-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "firehose.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"sts:ExternalId": ctx.account}},
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    access = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["s3:PutObject", "s3:GetObject", "s3:ListBucket",
                       "s3:GetBucketLocation", "s3:AbortMultipartUpload",
                       "s3:ListBucketMultipartUploads"],
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
        }],
    }
    iam.put_role_policy(RoleName=name, PolicyName="write-bucket", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="write-bucket"), "NoSuchEntity"))
    return arn


def _destination(role_arn: str, bucket: str, extension: str) -> dict:
    return {
        "RoleARN": role_arn,
        "BucketARN": f"arn:aws:s3:::{bucket}",
        "Prefix": "ext/",
        "ErrorOutputPrefix": "failed/",
        "BufferingHints": {"SizeInMBs": 1, "IntervalInSeconds": 0},
        "CompressionFormat": "GZIP",
        "FileExtension": extension,
    }


def _stream_exists(firehose, name: str) -> bool:
    try:
        firehose.describe_delivery_stream(DeliveryStreamName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return False
        raise
    return True


def _create_accepted_stream(ctx, firehose, name: str, config: dict) -> None:
    """Create the stream, retrying only while the new role is not yet assumable."""
    for attempt in range(10):
        try:
            firehose.create_delivery_stream(
                DeliveryStreamName=name, DeliveryStreamType="DirectPut",
                ExtendedS3DestinationConfiguration=config,
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidArgumentException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(lambda n=name: _delete_stream(firehose, n, _CLEANUP_WAIT_S))
    deadline = time.monotonic() + 240
    while True:
        desc = firehose.describe_delivery_stream(DeliveryStreamName=name)["DeliveryStreamDescription"]
        status = desc["DeliveryStreamStatus"]
        if status == "ACTIVE":
            return
        assert status == "CREATING", f"stream {name!r} reached status {status!r}, not ACTIVE"
        assert time.monotonic() < deadline, f"stream {name!r} still {status!r} after 240 s"
        time.sleep(2)


def _delivered_keys(s3, bucket: str, prefix: str) -> list[str]:
    keys = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        keys.extend(obj["Key"] for obj in page.get("Contents", []))
    return keys


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "concern:representation", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A FileExtension of 129 characters or holding a slash is refused with ValidationException
    and no stream; one of exactly 128 characters is accepted and ends every delivered object key.
    """
    firehose = ctx.client("firehose")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-xsvc-fhext-").lower()[:63]
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":  # us-east-1 takes no LocationConstraint
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    role_arn = _writer_role(ctx, iam, bucket)

    # The legal neighbour first: it also proves the role is assumable before the refusals.
    accepted = ctx.unique_name("sim2real-xsvc-fhext-ok-")[:64]
    _create_accepted_stream(ctx, firehose, accepted, _destination(role_arn, bucket, _EXT_AT_LIMIT))
    desc = firehose.describe_delivery_stream(DeliveryStreamName=accepted)["DeliveryStreamDescription"]
    kept = desc["Destinations"][0]["ExtendedS3DestinationDescription"].get("FileExtension")
    assert kept == _EXT_AT_LIMIT, (
        f"the accepted stream reports a FileExtension of {len(kept or '')} characters, "
        f"expected the {len(_EXT_AT_LIMIT)} it was created with")

    for bad, message in ((_EXT_OVER_LIMIT, _LENGTH_MESSAGE), (_EXT_WITH_SLASH, _PATTERN_MESSAGE)):
        refused = ctx.unique_name("sim2real-xsvc-fhext-no-")[:64]
        got = _refusal(lambda n=refused, b=bad: firehose.create_delivery_stream(
            DeliveryStreamName=n, DeliveryStreamType="DirectPut",
            ExtendedS3DestinationConfiguration=_destination(role_arn, bucket, b),
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        ))
        if got[0] != "ValidationException":
            # A refusal of any other kind may still have created the stream: delete it too.
            ctx.on_cleanup(lambda n=refused: _delete_stream(firehose, n, _CLEANUP_WAIT_S))
        assert got == ("ValidationException", message), (
            f"CreateDeliveryStream with a FileExtension of {len(bad)} characters ({bad[:12]!r}...) "
            f"answered {got!r}, expected ValidationException with {message!r}")
        assert not _stream_exists(firehose, refused), (
            f"the refused CreateDeliveryStream still left a stream named {refused!r}")

    firehose.put_record(DeliveryStreamName=accepted, Record={"Data": _PAYLOAD})
    deadline = time.monotonic() + 300
    keys = _delivered_keys(s3, bucket, "ext/")
    while not keys:
        assert time.monotonic() < deadline, "no object reached the bucket within 300 s of PutRecord"
        time.sleep(2)
        keys = _delivered_keys(s3, bucket, "ext/")
    assert len(keys) == 1, f"expected one delivered object for one record, got {len(keys)}: {keys!r}"
    key = keys[0]
    assert key.endswith(_EXT_AT_LIMIT) and not key.endswith(".gz"), (
        f"the delivered key ends {key[-20:]!r}; it must end with the 128-character extension "
        f"instead of the compression suffix")
    plain = gzip.decompress(s3.get_object(Bucket=bucket, Key=key)["Body"].read())
    assert plain == _PAYLOAD, f"the object decompresses to {plain!r}, expected {_PAYLOAD!r}"
    failed = _delivered_keys(s3, bucket, "failed/")
    assert failed == [], f"delivery wrote error output objects: {failed!r}"

    # Delete in-band so the bucket and role outlive the stream's background delete.
    _delete_stream(firehose, accepted, _DELETE_WAIT_S)

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
