"""tag-delivery-stream-existing-key-replaces-value."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-delivery-stream-existing-key-replaces-value"
GROUP = "tagging"
SERVICES = ["firehose"]

_TAG = {"Key": "sim2real", "Value": CHECK}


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


def _make_bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-fhtag-").lower()[:63]
    params = {"Bucket": name}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, name), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [_TAG]})
    return name


def _drop_bucket(s3, name: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=name, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=name)


def _make_role(ctx, iam, bucket: str) -> str:
    name = ctx.unique_name("sim2real-fhtag-role-")[:64]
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
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=[_TAG]
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    access = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["s3:PutObject", "s3:GetBucketLocation", "s3:ListBucket",
                       "s3:AbortMultipartUpload", "s3:ListBucketMultipartUploads"],
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
        }],
    }
    iam.put_role_policy(RoleName=name, PolicyName="deliver", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="deliver"), "NoSuchEntity"
    ))
    return arn


def _create_stream(fh, **kwargs) -> None:
    """CreateDeliveryStream, retried while the new role is not yet assumable."""
    for attempt in range(8):
        try:
            fh.create_delivery_stream(**kwargs)
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidArgumentException" or "assume" not in err["Message"]:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("the delivery role never became assumable for CreateDeliveryStream")


def _delete_stream(fh, name: str) -> None:
    """Delete the stream once it has left CREATING, then poll until it is no longer found."""
    deadline = time.monotonic() + 240
    while time.monotonic() < deadline:
        status = fh.describe_delivery_stream(DeliveryStreamName=name)[
            "DeliveryStreamDescription"]["DeliveryStreamStatus"]
        if status != "CREATING":
            break
        time.sleep(2)
    fh.delete_delivery_stream(DeliveryStreamName=name, AllowForceDelete=True)
    while time.monotonic() < deadline:
        try:
            fh.describe_delivery_stream(DeliveryStreamName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"delivery stream {name} still described 240 s after its delete")


def _tags_of(fh, name: str) -> list:
    out, start = [], None
    while True:
        kwargs = {"DeliveryStreamName": name}
        if start:
            kwargs["ExclusiveStartTagKey"] = start
        page = fh.list_tags_for_delivery_stream(**kwargs)
        out.extend(page["Tags"])
        if not page.get("HasMoreTags") or not page["Tags"]:
            return out
        start = page["Tags"][-1]["Key"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """TagDeliveryStream with a key the stream already carries replaces that key's value in place,
    leaves the other tags alone, and treats a key differing only in case as a separate tag.
    """
    fh = ctx.client("firehose")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = _make_bucket(ctx, s3)
    role_arn = _make_role(ctx, iam, bucket)
    name = ctx.unique_name("sim2real-fhtag-")[:64]

    _create_stream(
        fh,
        DeliveryStreamName=name,
        DeliveryStreamType="DirectPut",
        ExtendedS3DestinationConfiguration={
            "RoleARN": role_arn,
            "BucketARN": f"arn:aws:s3:::{bucket}",
        },
        Tags=[_TAG, {"Key": "tier", "Value": "bronze"}, {"Key": "owner", "Value": "ingest"}],
    )
    ctx.on_cleanup(_teardown(lambda: _delete_stream(fh, name), "ResourceNotFoundException"))

    before = {t["Key"]: t.get("Value") for t in _tags_of(fh, name)}
    assert before == {"sim2real": CHECK, "tier": "bronze", "owner": "ingest"}, (
        f"tags read back after create were {before!r}"
    )

    fh.tag_delivery_stream(DeliveryStreamName=name, Tags=[{"Key": "tier", "Value": "gold"}])
    after = _tags_of(fh, name)
    tier_entries = [t for t in after if t["Key"] == "tier"]
    assert tier_entries == [{"Key": "tier", "Value": "gold"}], (
        f"after re-tagging 'tier' the stream lists these 'tier' entries: {tier_entries!r}"
    )
    assert {t["Key"]: t.get("Value") for t in after} == {
        "sim2real": CHECK, "tier": "gold", "owner": "ingest"
    }, f"re-tagging one key changed the tag set to {after!r}"

    fh.tag_delivery_stream(DeliveryStreamName=name, Tags=[{"Key": "Tier", "Value": "silver"}])
    cased = {t["Key"]: t.get("Value") for t in _tags_of(fh, name)}
    assert cased == {"sim2real": CHECK, "tier": "gold", "Tier": "silver", "owner": "ingest"}, (
        f"a key differing only in case should be its own tag; the stream lists {cased!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
