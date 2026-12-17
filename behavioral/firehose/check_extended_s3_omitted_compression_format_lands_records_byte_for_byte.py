"""extended-s3-omitted-compression-format-lands-records-byte-for-byte."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "extended-s3-omitted-compression-format-lands-records-byte-for-byte"
GROUP = "delivery-format"
SERVICES = ["firehose"]

_PREFIX = "raw/"
# Bytes that would not survive any compression or text re-encoding unchanged.
_PAYLOAD = b"\x1f\x8b\x08 not-gzip \xc3\xa9\xe2\x82\xac \x00\xff tail\n"
_COMPRESSED_SUFFIXES = (".gz", ".zip", ".snappy", ".parquet", ".orc")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [
            {"Key": v["Key"], "VersionId": v["VersionId"]}
            for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
        ]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})


def _make_bucket(ctx) -> str:
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-fhraw-")
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )

    def _drop() -> None:
        _empty_bucket(s3, bucket)
        s3.delete_bucket(Bucket=bucket)

    ctx.on_cleanup(_teardown(_drop, "NoSuchBucket"))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )
    return bucket


def _make_role(ctx, bucket: str) -> str:
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-fhraw-role-")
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
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    access = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": [
                "s3:AbortMultipartUpload", "s3:GetBucketLocation", "s3:GetObject",
                "s3:ListBucket", "s3:ListBucketMultipartUploads", "s3:PutObject",
            ],
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
        }],
    }
    iam.put_role_policy(RoleName=role, PolicyName="deliver", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="deliver"), "NoSuchEntity"
    ))
    return arn


def _delete_stream(firehose, name: str) -> None:
    firehose.delete_delivery_stream(DeliveryStreamName=name, AllowForceDelete=True)
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        try:
            firehose.describe_delivery_stream(DeliveryStreamName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"delivery stream {name!r} still described 180 s after its delete")


def _create_stream(ctx, name: str, bucket: str, role_arn: str) -> None:
    """Create the stream with no CompressionFormat, retrying only while the new role propagates."""
    firehose = ctx.client("firehose")
    dest = {
        "RoleARN": role_arn,
        "BucketARN": f"arn:aws:s3:::{bucket}",
        "Prefix": _PREFIX,
        "ErrorOutputPrefix": "failed/",
        "BufferingHints": {"SizeInMBs": 1, "IntervalInSeconds": 0},
    }
    ctx.on_cleanup(_teardown(lambda: _delete_stream(firehose, name), "ResourceNotFoundException"))
    for attempt in range(10):
        try:
            firehose.create_delivery_stream(
                DeliveryStreamName=name,
                DeliveryStreamType="DirectPut",
                ExtendedS3DestinationConfiguration=dest,
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidArgumentException" or "assume role" not in err["Message"]:
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 * (attempt + 1), 10))


def _wait_active(firehose, name: str) -> dict:
    deadline = time.monotonic() + 240
    while True:
        desc = firehose.describe_delivery_stream(DeliveryStreamName=name)["DeliveryStreamDescription"]
        status = desc["DeliveryStreamStatus"]
        if status == "ACTIVE":
            return desc
        assert status == "CREATING", f"stream {name!r} reached {status!r} instead of ACTIVE"
        assert time.monotonic() < deadline, f"stream {name!r} still {status!r} after 240 s"
        time.sleep(2)


def _delivered(s3, bucket: str) -> list[str]:
    keys = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys.extend(o["Key"] for o in page.get("Contents", []))
    return sorted(keys)


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """An ExtendedS3 destination created without CompressionFormat reports UNCOMPRESSED and lands
    each record's bytes unchanged under the configured prefix, with no compression suffix on the key.

    Reference: https://docs.aws.amazon.com/firehose/latest/APIReference/API_ExtendedS3DestinationConfiguration.html
    """
    firehose = ctx.client("firehose")
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx)
    role_arn = _make_role(ctx, bucket)
    name = ctx.unique_name("sim2real-fhraw-")
    _create_stream(ctx, name, bucket, role_arn)

    desc = _wait_active(firehose, name)
    dest = desc["Destinations"][0]["ExtendedS3DestinationDescription"]
    assert dest["CompressionFormat"] == "UNCOMPRESSED", (
        f"an ExtendedS3 destination created without CompressionFormat reports "
        f"{dest['CompressionFormat']!r}, expected the documented default 'UNCOMPRESSED'"
    )
    assert dest["Prefix"] == _PREFIX, f"Prefix reads {dest['Prefix']!r}, expected {_PREFIX!r}"

    put = firehose.put_record(DeliveryStreamName=name, Record={"Data": _PAYLOAD})
    assert put["RecordId"], f"PutRecord returned no RecordId: {put!r}"

    deadline = time.monotonic() + 240
    keys = _delivered(s3, bucket)
    while not keys:
        assert time.monotonic() < deadline, (
            f"no object reached bucket {bucket!r} within 240 s of PutRecord on a 0 s buffer"
        )
        time.sleep(2)
        keys = _delivered(s3, bucket)

    stray = [k for k in keys if not k.startswith(_PREFIX)]
    assert stray == [], f"objects landed outside the {_PREFIX!r} prefix: {stray!r}"
    for key in keys:
        assert not key.endswith(_COMPRESSED_SUFFIXES), (
            f"delivered key {key!r} carries a compression suffix although the stream is UNCOMPRESSED"
        )
        body = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
        # Delivery is at-least-once, so every object holds the one record, possibly repeated.
        copies, rest = divmod(len(body), len(_PAYLOAD))
        assert rest == 0 and copies >= 1 and body == _PAYLOAD * copies, (
            f"object {key!r} holds {body[:120]!r} ({len(body)} bytes); expected the record's "
            f"{len(_PAYLOAD)} bytes {_PAYLOAD!r} stored unchanged"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
