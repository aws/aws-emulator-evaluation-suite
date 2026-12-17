"""update-destination-s3-and-extended-s3-updates-together-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-destination-s3-and-extended-s3-updates-together-rejected"
GROUP = "destination-update"
SERVICES = ["firehose"]

_TAG = {"Key": "sim2real", "Value": CHECK}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _own_bucket(ctx) -> str:
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-fhdual-")
    args = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)

    def empty_and_delete() -> None:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for item in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"])
        s3.delete_bucket(Bucket=bucket)

    ctx.on_cleanup(_teardown(empty_and_delete, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [_TAG]})
    return bucket


def _delivery_role(ctx, bucket: str) -> str:
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-fhdual-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "firehose.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[_TAG])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    access = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["s3:PutObject", "s3:GetObject", "s3:ListBucket", "s3:GetBucketLocation",
                       "s3:AbortMultipartUpload", "s3:ListBucketMultipartUploads"],
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
        }],
    }
    iam.put_role_policy(RoleName=role, PolicyName="delivery", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="delivery"), "NoSuchEntity"))
    return arn


def _delete_stream(fh, name: str) -> None:
    fh.delete_delivery_stream(DeliveryStreamName=name, AllowForceDelete=True)
    deadline = time.monotonic() + 240
    while time.monotonic() < deadline:
        try:
            fh.describe_delivery_stream(DeliveryStreamName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"stream {name} still described 240 s after its delete")


def _create_stream(ctx, fh, name: str, s3_config: dict) -> None:
    """Create the stream, retrying while the new role is not yet assumable by the service."""
    for attempt in range(10):
        try:
            fh.create_delivery_stream(DeliveryStreamName=name, DeliveryStreamType="DirectPut",
                                      ExtendedS3DestinationConfiguration=s3_config, Tags=[_TAG])
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidArgumentException" or "assume" not in err.get("Message", ""):
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: _delete_stream(fh, name), "ResourceNotFoundException"))


def _describe_when(fh, name: str, ready, what: str) -> dict:
    deadline = time.monotonic() + 300
    last = None
    while time.monotonic() < deadline:
        last = fh.describe_delivery_stream(DeliveryStreamName=name)["DeliveryStreamDescription"]
        if ready(last):
            return last
        time.sleep(2)
    raise AssertionError(f"{what} not reached within 300 s; last description {last!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateDestination naming both S3DestinationUpdate and ExtendedS3DestinationUpdate is refused
    and leaves the destination and its version as they were; the extended update alone applies.
    """
    fh = ctx.client("firehose")
    bucket = _own_bucket(ctx)
    role_arn = _delivery_role(ctx, bucket)
    name = ctx.unique_name("sim2real-fhdual-")

    _create_stream(ctx, fh, name, {"RoleARN": role_arn, "BucketARN": f"arn:aws:s3:::{bucket}",
                                   "Prefix": "before/"})
    desc = _describe_when(fh, name, lambda d: d["DeliveryStreamStatus"] == "ACTIVE",
                          "stream ACTIVE")
    version = desc["VersionId"]
    dest_id = desc["Destinations"][0]["DestinationId"]

    code, message = _refusal(lambda: fh.update_destination(
        DeliveryStreamName=name, CurrentDeliveryStreamVersionId=version,
        DestinationId=dest_id,
        S3DestinationUpdate={"Prefix": "after/"},
        ExtendedS3DestinationUpdate={"Prefix": "after/"},
    ))
    assert (code, message) == (
        "InvalidArgumentException",
        "Exactly one of s3DestinationUpdate or extendedS3DestinationUpdate must be specified.",
    ), f"both S3 update forms in one request answered {(code, message)!r}"

    unchanged = fh.describe_delivery_stream(DeliveryStreamName=name)["DeliveryStreamDescription"]
    assert unchanged["VersionId"] == version, (
        f"the refused update moved VersionId from {version!r} to {unchanged['VersionId']!r}"
    )
    prefix = unchanged["Destinations"][0]["ExtendedS3DestinationDescription"].get("Prefix")
    assert prefix == "before/", f"the refused update changed the prefix to {prefix!r}"

    fh.update_destination(
        DeliveryStreamName=name, CurrentDeliveryStreamVersionId=version,
        DestinationId=dest_id, ExtendedS3DestinationUpdate={"Prefix": "after/"},
    )
    expected_version = str(int(version) + 1)
    applied = _describe_when(
        fh, name,
        lambda d: d["VersionId"] == expected_version and d["DeliveryStreamStatus"] == "ACTIVE",
        f"VersionId {expected_version}",
    )
    new_prefix = applied["Destinations"][0]["ExtendedS3DestinationDescription"].get("Prefix")
    assert new_prefix == "after/", f"the extended update alone left the prefix at {new_prefix!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
