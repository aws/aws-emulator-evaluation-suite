"""buffering-hints-one-member-given-completes-the-other-with-its-default."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "buffering-hints-one-member-given-completes-the-other-with-its-default"
GROUP = "defaults"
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


def _bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-fhbuf-").lower()[:63]
    params = {"Bucket": name}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete(s3, name), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [_TAG]})
    return name


def _empty_and_delete(s3, name: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
        objs = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if objs:
            s3.delete_objects(Bucket=name, Delete={"Objects": objs})
    s3.delete_bucket(Bucket=name)


def _role(ctx, iam, bucket: str) -> str:
    name = ctx.unique_name("sim2real-fhbuf-role-")[:64]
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
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["s3:PutObject", "s3:GetBucketLocation", "s3:ListBucket"],
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
        }],
    }
    iam.put_role_policy(RoleName=name, PolicyName="write-bucket", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="write-bucket"), "NoSuchEntity"
    ))
    return arn


def _create(fh, **kwargs) -> None:
    """CreateDeliveryStream, retried while the new role cannot be assumed yet."""
    for attempt in range(8):
        try:
            fh.create_delivery_stream(**kwargs)
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidArgumentException" or "assume" not in err["Message"]:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("CreateDeliveryStream kept refusing the role as not assumable")


def _status(fh, name: str):
    """The stream's status, or None once it is not found."""
    try:
        desc = fh.describe_delivery_stream(DeliveryStreamName=name)["DeliveryStreamDescription"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise
    return desc["DeliveryStreamStatus"]


def _retire_all(fh, names: list) -> None:
    """Delete every listed stream that exists, each once it has left CREATING, then poll all gone."""
    deadline = time.monotonic() + 240
    pending = list(names)
    while pending and time.monotonic() < deadline:
        for name in list(pending):
            status = _status(fh, name)
            if status is None:
                pending.remove(name)
            elif status != "CREATING":
                fh.delete_delivery_stream(DeliveryStreamName=name, AllowForceDelete=True)
                pending.remove(name)
        if pending:
            time.sleep(2)
    while time.monotonic() < deadline:
        left = [n for n in names if _status(fh, n) is not None]
        if not left and not pending:
            return
        time.sleep(2)
    raise AssertionError(f"delivery streams {names} were not all gone within 240 s of cleanup")


def _described_hints(fh, name: str) -> dict:
    desc = fh.describe_delivery_stream(DeliveryStreamName=name)["DeliveryStreamDescription"]
    return desc["Destinations"][0]["ExtendedS3DestinationDescription"]["BufferingHints"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CreateDeliveryStream naming only one BufferingHints member is accepted and the stream
    describes the omitted member at its default (5 MiB, 300 s) beside the given value.
    """
    fh = ctx.client("firehose")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = _bucket(ctx, s3)
    role_arn = _role(ctx, iam, bucket)

    cases = (
        ("size", {"SizeInMBs": 2}, {"SizeInMBs": 2, "IntervalInSeconds": 300}),
        ("interval", {"IntervalInSeconds": 120}, {"SizeInMBs": 5, "IntervalInSeconds": 120}),
    )
    names = [ctx.unique_name(f"sim2real-fhbuf-{label}-")[:64] for label, _, _ in cases]
    # One cleanup deletes both streams before waiting; it skips a stream never created.
    ctx.on_cleanup(_teardown(lambda: _retire_all(fh, names), "ResourceNotFoundException"))
    for name, (label, given, expected) in zip(names, cases):
        _create(
            fh,
            DeliveryStreamName=name,
            DeliveryStreamType="DirectPut",
            ExtendedS3DestinationConfiguration={
                "RoleARN": role_arn,
                "BucketARN": f"arn:aws:s3:::{bucket}",
                "Prefix": f"{label}/",
                "ErrorOutputPrefix": f"{label}-errors/",
                "BufferingHints": given,
            },
            Tags=[_TAG],
        )
        hints = _described_hints(fh, name)
        assert hints == expected, (
            f"BufferingHints {given!r} given alone is described as {hints!r}, expected {expected!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
