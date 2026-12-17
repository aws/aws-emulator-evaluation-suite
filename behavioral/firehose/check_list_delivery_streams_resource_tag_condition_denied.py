"""list-delivery-streams-resource-tag-condition-denied."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-delivery-streams-resource-tag-condition-denied"
GROUP = "access-control"
SERVICES = ["firehose"]

_TAG = {"Key": "sim2real", "Value": CHECK}
_POLICY = "firehose-reader"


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


def _denied(fn) -> tuple:
    """``(code, message)`` of the refusal ``fn`` raises; a success raises with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _retrying(fn, codes: set, attempts: int = 10):
    """``fn()``, retried with backoff while a fresh key or policy answers one of ``codes``."""
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes or attempt == attempts - 1:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-fhlist-").lower()[:63]
    args = {"Bucket": name}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(_teardown(lambda: _remove_bucket(s3, name), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [_TAG]})
    return name


def _remove_bucket(s3, name: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=name, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=name)


def _delivery_role(ctx, iam, bucket: str) -> str:
    name = ctx.unique_name("sim2real-fhlist-role-")[:64]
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
            "Action": ["s3:PutObject", "s3:GetBucketLocation", "s3:ListBucket"],
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
        }],
    }
    iam.put_role_policy(RoleName=name, PolicyName="deliver", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="deliver"), "NoSuchEntity"
    ))
    return arn


def _create_stream(fh, **kwargs) -> None:
    """CreateDeliveryStream, retried while the new role is not assumable yet."""
    for attempt in range(8):
        try:
            fh.create_delivery_stream(**kwargs)
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidArgumentException" or "assume" not in err["Message"]:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("CreateDeliveryStream never accepted the new delivery role")


def _drop_stream(fh, name: str) -> None:
    """Delete the stream once it leaves CREATING, then poll until it is not found."""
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


def _tag_scoped_policy(tag_key: str, tag_value: str) -> str:
    condition = {"StringEquals": {f"aws:ResourceTag/{tag_key}": tag_value}}
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["firehose:DescribeDeliveryStream", "firehose:ListDeliveryStreams"],
            "Resource": "*",
            "Condition": condition,
        }],
    })


def _unconditional_policy() -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["firehose:DescribeDeliveryStream", "firehose:ListDeliveryStreams"],
            "Resource": "*",
        }],
    })


def _lists(fh, name: str) -> bool:
    start = None
    while True:
        kwargs = {"Limit": 100}
        if start:
            kwargs["ExclusiveStartDeliveryStreamName"] = start
        page = fh.list_delivery_streams(**kwargs)
        names = page["DeliveryStreamNames"]
        if name in names:
            return True
        if not page.get("HasMoreDeliveryStreams") or not names:
            return False
        start = names[-1]


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An aws:ResourceTag condition admits DescribeDeliveryStream on a stream carrying the tag, but
    the same condition never admits ListDeliveryStreams, which only an unconditional allow grants.

    Reference: https://docs.aws.amazon.com/firehose/latest/dev/controlling-access.html
    """
    fh = ctx.client("firehose")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = _bucket(ctx, s3)
    role_arn = _delivery_role(ctx, iam, bucket)
    stream = ctx.unique_name("sim2real-fhlist-")[:64]
    tag_key, tag_value = "team", ctx.unique_name("readers-")
    _create_stream(
        fh,
        DeliveryStreamName=stream,
        DeliveryStreamType="DirectPut",
        ExtendedS3DestinationConfiguration={
            "RoleARN": role_arn,
            "BucketARN": f"arn:aws:s3:::{bucket}",
        },
        Tags=[_TAG, {"Key": tag_key, "Value": tag_value}],
    )
    ctx.on_cleanup(_teardown(lambda: _drop_stream(fh, stream), "ResourceNotFoundException"))

    user = ctx.unique_name("sim2real-fhlist-user-")[:64]
    user_arn = iam.create_user(UserName=user, Tags=[_TAG])["User"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_user(UserName=user), "NoSuchEntity"))
    iam.put_user_policy(UserName=user, PolicyName=_POLICY,
                        PolicyDocument=_tag_scoped_policy(tag_key, tag_value))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_user_policy(UserName=user, PolicyName=_POLICY), "NoSuchEntity"
    ))
    key = iam.create_access_key(UserName=user)["AccessKey"]
    key_id = key["AccessKeyId"]
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_access_key(UserName=user, AccessKeyId=key_id), "NoSuchEntity"
    ))
    as_user = ctx.client("firehose", creds={
        "aws_access_key_id": key_id, "aws_secret_access_key": key["SecretAccessKey"],
    })

    # A new key and policy take a few seconds to be honoured; the tag-scoped describe proves both.
    described = _retrying(
        lambda: as_user.describe_delivery_stream(DeliveryStreamName=stream),
        {"UnrecognizedClientException", "AccessDeniedException"},
    )["DeliveryStreamDescription"]
    assert described["DeliveryStreamName"] == stream, (
        f"the tag-scoped describe returned stream {described['DeliveryStreamName']!r}"
    )

    refused = _denied(lambda: as_user.list_delivery_streams(Limit=10))
    assert refused == (
        "AccessDeniedException",
        f"User: {user_arn} is not authorized to perform: firehose:ListDeliveryStreams because "
        "no identity-based policy allows the firehose:ListDeliveryStreams action",
    ), f"ListDeliveryStreams under a resource-tag condition was answered {refused!r}"

    iam.put_user_policy(UserName=user, PolicyName=_POLICY, PolicyDocument=_unconditional_policy())
    listed = _retrying(lambda: _lists(as_user, stream), {"AccessDeniedException"})
    assert listed, "with an unconditional allow, ListDeliveryStreams does not list the stream"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
