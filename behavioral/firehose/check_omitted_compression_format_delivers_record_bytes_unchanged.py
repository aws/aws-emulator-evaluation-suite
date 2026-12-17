"""omitted-compression-format-delivers-record-bytes-unchanged."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "omitted-compression-format-delivers-record-bytes-unchanged"
GROUP = "s3-delivery"
SERVICES = ["firehose"]

_GZIP_MAGIC = b"\x1f\x8b"


def _undo(step, *missing_codes):
    """Cleanup wrapper: the named codes mean the resource is already gone; anything else raises."""
    def _call():
        try:
            step()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing_codes:
                raise
    return _call


def _remove_bucket(s3, bucket):
    pages = s3.get_paginator("list_object_versions").paginate(Bucket=bucket)
    for page in pages:
        batch = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                 for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if batch:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": batch, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _remove_role(iam, role):
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _remove_stream(fh, name):
    """Delete the stream, then poll Describe until it reports the stream gone."""
    # A stream still CREATING refuses deletion, so wait for it to leave that state first.
    until = time.monotonic() + 240
    while time.monotonic() < until:
        state = fh.describe_delivery_stream(
            DeliveryStreamName=name)["DeliveryStreamDescription"]["DeliveryStreamStatus"]
        if state != "CREATING":
            break
        time.sleep(2)
    fh.delete_delivery_stream(DeliveryStreamName=name, AllowForceDelete=True)
    until = time.monotonic() + 240
    while time.monotonic() < until:
        try:
            fh.describe_delivery_stream(DeliveryStreamName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"stream {name} was still described 240 s after DeleteDeliveryStream")


def _delivered(s3, bucket, prefix):
    """Every object under ``prefix`` as {key: body}."""
    found = {}
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        for obj in page.get("Contents", []):
            found[obj["Key"]] = s3.get_object(Bucket=bucket, Key=obj["Key"])["Body"].read()
    return found


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """An S3 destination created without CompressionFormat reports UNCOMPRESSED, and a record put
    through it lands in the bucket as exactly the bytes sent, with no gzip framing.
    """
    fh = ctx.client("firehose")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-fh-rawbytes-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_undo(lambda: _remove_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    role = ctx.unique_name("sim2real-fh-rawbytes-")[:64]
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow",
                           "Principal": {"Service": "firehose.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: _remove_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="write-bucket", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow",
                       "Action": ["s3:PutObject", "s3:GetBucketLocation", "s3:ListBucket",
                                  "s3:AbortMultipartUpload", "s3:ListBucketMultipartUploads"],
                       "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]}],
    }))

    stream = ctx.unique_name("sim2real-fh-rawbytes-")[:64]
    destination = {
        "RoleARN": role_arn,
        "BucketARN": f"arn:aws:s3:::{bucket}",
        "Prefix": "plain/",
        "ErrorOutputPrefix": "errors/",
        "BufferingHints": {"SizeInMBs": 1, "IntervalInSeconds": 0},
    }
    # A role created moments ago is refused until IAM propagates; retry that refusal only.
    for attempt in range(10):
        try:
            fh.create_delivery_stream(
                DeliveryStreamName=stream, DeliveryStreamType="DirectPut",
                ExtendedS3DestinationConfiguration=destination,
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidArgumentException" or "assume" not in err["Message"].lower() \
                    or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_undo(lambda: _remove_stream(fh, stream), "ResourceNotFoundException"))

    until = time.monotonic() + 180
    desc = {}
    while time.monotonic() < until:
        desc = fh.describe_delivery_stream(DeliveryStreamName=stream)["DeliveryStreamDescription"]
        if desc["DeliveryStreamStatus"] == "ACTIVE":
            break
        time.sleep(2)
    assert desc.get("DeliveryStreamStatus") == "ACTIVE", (
        f"stream status is {desc.get('DeliveryStreamStatus')!r}, expected ACTIVE"
    )
    dest = desc["Destinations"][0]
    assert dest["ExtendedS3DestinationDescription"]["CompressionFormat"] == "UNCOMPRESSED", (
        f"extended S3 description reports {dest['ExtendedS3DestinationDescription']!r}"
    )
    assert dest["S3DestinationDescription"]["CompressionFormat"] == "UNCOMPRESSED", (
        f"S3 description reports {dest['S3DestinationDescription']!r}"
    )

    payload = json.dumps({"stream": stream, "body": "plain-bytes " * 40}).encode() + b"\n"
    put = fh.put_record(DeliveryStreamName=stream, Record={"Data": payload})
    assert put["RecordId"], f"PutRecord returned no RecordId: {put!r}"

    until = time.monotonic() + min(420.0, max((ctx.time_left() or 900.0) - 90.0, 60.0))
    objects = {}
    while time.monotonic() < until:
        objects = _delivered(s3, bucket, "plain/")
        if objects:
            break
        time.sleep(2)
    assert objects, "no object reached the bucket under plain/ before the deadline"
    assert len(objects) == 1, f"one record produced {len(objects)} objects: {sorted(objects)!r}"
    (key, body), = objects.items()
    assert not key.endswith(".gz"), f"object key {key!r} carries a gzip extension"
    assert body[:2] != _GZIP_MAGIC, f"object body starts with gzip magic: {body[:16]!r}"
    assert body == payload, (
        f"delivered {len(body)} bytes that differ from the {len(payload)} bytes put: "
        f"{body[:80]!r} vs {payload[:80]!r}"
    )
    assert not _delivered(s3, bucket, "errors/"), "the delivery wrote objects under errors/"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
