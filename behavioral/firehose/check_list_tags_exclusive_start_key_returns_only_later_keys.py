"""list-tags-exclusive-start-key-returns-only-later-keys."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-tags-exclusive-start-key-returns-only-later-keys"
GROUP = "tagging"
SERVICES = ["firehose"]

_KEYS = ["delta", "alpha", "foxtrot", "charlie"]


def _on_teardown(fn, *gone):
    """Teardown step; ``gone`` codes mean the resource no longer exists, other errors raise."""
    def _step():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise
    return _step


def _bucket_gone(s3, bucket):
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        entries = [{"Key": e["Key"], "VersionId": e["VersionId"]}
                   for e in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if entries:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": entries, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _role_gone(iam, role):
    for pname in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=pname)
    iam.delete_role(RoleName=role)


def _stream_gone(fh, name):
    """Delete the stream; return once Describe reports ResourceNotFoundException."""
    # A stream still CREATING refuses deletion, so wait for it to leave that state first.
    limit = time.monotonic() + 240
    while time.monotonic() < limit:
        state = fh.describe_delivery_stream(
            DeliveryStreamName=name)["DeliveryStreamDescription"]["DeliveryStreamStatus"]
        if state != "CREATING":
            break
        time.sleep(2)
    fh.delete_delivery_stream(DeliveryStreamName=name, AllowForceDelete=True)
    limit = time.monotonic() + 240
    while time.monotonic() < limit:
        try:
            fh.describe_delivery_stream(DeliveryStreamName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"stream {name} still exists 240 s after the delete")


def _page(fh, stream, **extra):
    """(keys, HasMoreTags) of one ListTagsForDeliveryStream page."""
    # fixed-wait: the operation allows five calls per second per account, so calls are spaced.
    time.sleep(0.5)
    got = fh.list_tags_for_delivery_stream(DeliveryStreamName=stream, Limit=50, **extra)
    return [t["Key"] for t in got["Tags"]], got["HasMoreTags"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListTagsForDeliveryStream with ExclusiveStartTagKey returns only the keys after it, whether
    that key is a tag on the stream or a key it does not carry; after the last key, none.
    """
    fh = ctx.client("firehose")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-fh-tagstart-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_on_teardown(lambda: _bucket_gone(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    role = ctx.unique_name("sim2real-fh-tagstart-")[:64]
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Principal": {"Service": "firehose.amazonaws.com"},
                           "Effect": "Allow", "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_on_teardown(lambda: _role_gone(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="s3-put", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow",
                       "Action": ["s3:PutObject", "s3:GetBucketLocation", "s3:ListBucket",
                                  "s3:AbortMultipartUpload", "s3:ListBucketMultipartUploads"],
                       "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]}],
    }))

    stream = ctx.unique_name("sim2real-fh-tagstart-")[:64]
    stream_tags = [{"Key": k, "Value": f"value-{k}"} for k in _KEYS]
    stream_tags.append({"Key": "sim2real", "Value": CHECK})
    # A just-created role is refused until Firehose can assume it; retry that one refusal.
    for attempt in range(10):
        try:
            fh.create_delivery_stream(
                DeliveryStreamName=stream, DeliveryStreamType="DirectPut",
                ExtendedS3DestinationConfiguration={
                    "RoleARN": role_arn, "BucketARN": f"arn:aws:s3:::{bucket}",
                },
                Tags=stream_tags,
            )
            break
        except ClientError as exc:
            e = exc.response["Error"]
            if e["Code"] != "InvalidArgumentException" or "assume" not in e["Message"].lower() \
                    or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_on_teardown(lambda: _stream_gone(fh, stream), "ResourceNotFoundException"))

    limit = time.monotonic() + 180
    status = None
    while time.monotonic() < limit:
        status = fh.describe_delivery_stream(
            DeliveryStreamName=stream)["DeliveryStreamDescription"]["DeliveryStreamStatus"]
        if status == "ACTIVE":
            break
        time.sleep(2)
    assert status == "ACTIVE", f"stream status is {status!r}, expected ACTIVE"

    every = sorted(t["Key"] for t in stream_tags)
    limit = time.monotonic() + 60
    full, more = [], None
    while time.monotonic() < limit:
        full, more = _page(fh, stream)
        if sorted(full) == every:
            break
        time.sleep(2)
    assert sorted(full) == every, f"unfiltered listing returned {full!r}, expected keys {every!r}"
    assert more is False, f"all {len(every)} tags fit one page, yet HasMoreTags is {more!r}"

    for start in ("charlie", "bravo", "echo", "alpha"):
        expected = [k for k in every if k > start]
        keys, more = _page(fh, stream, ExclusiveStartTagKey=start)
        assert sorted(keys) == expected, (
            f"ExclusiveStartTagKey={start!r} returned {keys!r}, expected exactly {expected!r}"
        )
        assert more is False, f"ExclusiveStartTagKey={start!r} reported HasMoreTags={more!r}"

    keys, more = _page(fh, stream, ExclusiveStartTagKey=every[-1])
    assert keys == [] and more is False, (
        f"starting after the last key {every[-1]!r} returned {keys!r}, HasMoreTags={more!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
