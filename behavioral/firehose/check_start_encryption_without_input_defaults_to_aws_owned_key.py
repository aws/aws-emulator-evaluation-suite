"""start-encryption-without-input-defaults-to-aws-owned-key."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-encryption-without-input-defaults-to-aws-owned-key"
GROUP = "encryption"
SERVICES = ["firehose"]


def _cleanup(action, *absent):
    """Run ``action`` at teardown; error codes in ``absent`` mean it is already gone."""
    def _do():
        try:
            action()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise
    return _do


def _purge_bucket(s3, bucket):
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        keys = [{"Key": i["Key"], "VersionId": i["VersionId"]}
                for i in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _purge_role(iam, role):
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


def _purge_stream(fh, name):
    """Delete the stream and hold teardown until Describe answers not-found."""
    # A stream still CREATING refuses deletion, so wait for it to leave that state first.
    stop = time.monotonic() + 240
    while time.monotonic() < stop:
        state = fh.describe_delivery_stream(
            DeliveryStreamName=name)["DeliveryStreamDescription"]["DeliveryStreamStatus"]
        if state != "CREATING":
            break
        time.sleep(2)
    fh.delete_delivery_stream(DeliveryStreamName=name, AllowForceDelete=True)
    stop = time.monotonic() + 240
    while time.monotonic() < stop:
        try:
            fh.describe_delivery_stream(DeliveryStreamName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"stream {name} survived 240 s after DeleteDeliveryStream")


def _encryption(fh, name):
    return fh.describe_delivery_stream(DeliveryStreamName=name)[
        "DeliveryStreamDescription"]["DeliveryStreamEncryptionConfiguration"]


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:data-plane", "concern:representation",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """StartDeliveryStreamEncryption with no key input encrypts with an AWS owned key: the stream
    reaches ENABLED with KeyType AWS_OWNED_CMK and no KeyARN, and PutRecord reports Encrypted.
    """
    fh = ctx.client("firehose")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-fh-ssedef-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_cleanup(lambda: _purge_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    role = ctx.unique_name("sim2real-fh-ssedef-")[:64]
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                           "Principal": {"Service": "firehose.amazonaws.com"}}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_cleanup(lambda: _purge_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="bucket-write", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow",
                       "Action": ["s3:PutObject", "s3:GetBucketLocation", "s3:ListBucket",
                                  "s3:AbortMultipartUpload", "s3:ListBucketMultipartUploads"],
                       "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]}],
    }))

    stream = ctx.unique_name("sim2real-fh-ssedef-")[:64]
    # Firehose refuses a role it cannot assume yet; only that refusal is retried, a bounded number of times.
    for attempt in range(10):
        try:
            fh.create_delivery_stream(
                DeliveryStreamName=stream, DeliveryStreamType="DirectPut",
                ExtendedS3DestinationConfiguration={
                    "RoleARN": role_arn, "BucketARN": f"arn:aws:s3:::{bucket}",
                    "Prefix": "sse/", "ErrorOutputPrefix": "sse-errors/",
                },
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )
            break
        except ClientError as exc:
            info = exc.response["Error"]
            if info["Code"] != "InvalidArgumentException" or "assume" not in info["Message"].lower() \
                    or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_cleanup(lambda: _purge_stream(fh, stream), "ResourceNotFoundException"))

    stop = time.monotonic() + 180
    status = None
    while time.monotonic() < stop:
        status = fh.describe_delivery_stream(
            DeliveryStreamName=stream)["DeliveryStreamDescription"]["DeliveryStreamStatus"]
        if status == "ACTIVE":
            break
        time.sleep(2)
    assert status == "ACTIVE", f"stream status is {status!r}, expected ACTIVE"

    before = _encryption(fh, stream)
    assert before["Status"] == "DISABLED", f"a new stream reports encryption {before!r}"
    plain = fh.put_record(DeliveryStreamName=stream, Record={"Data": b"before-sse\n"})
    assert plain["Encrypted"] is False, f"PutRecord before encryption reported {plain!r}"

    fh.start_delivery_stream_encryption(DeliveryStreamName=stream)

    stop = time.monotonic() + 180
    after = before
    while time.monotonic() < stop:
        after = _encryption(fh, stream)
        if after["Status"] == "ENABLED":
            break
        time.sleep(2)
    assert after["Status"] == "ENABLED", f"encryption settled at {after!r}, expected ENABLED"
    assert after["KeyType"] == "AWS_OWNED_CMK", f"default key type is {after.get('KeyType')!r}"
    assert "KeyARN" not in after, f"an AWS owned key reported a KeyARN: {after!r}"

    # Records written up to a few seconds after ENABLED may still go unencrypted.
    sealed = None
    for _ in range(10):
        sealed = fh.put_record(DeliveryStreamName=stream, Record={"Data": b"after-sse\n"})
        if sealed["Encrypted"] is True:
            break
        time.sleep(2)
    assert sealed["Encrypted"] is True, f"PutRecord after ENABLED still reports {sealed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
