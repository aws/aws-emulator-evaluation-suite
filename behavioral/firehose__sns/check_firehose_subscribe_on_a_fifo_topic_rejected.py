"""firehose-subscribe-on-a-fifo-topic-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "firehose-subscribe-on-a-fifo-topic-rejected"
GROUP = "firehose-subscription"
SERVICES = ["firehose", "sns"]

_TAG = [{"Key": "sim2real", "Value": CHECK}]


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _gone(fn, *codes: str):
    """A cleanup that runs ``fn`` and treats only ``codes`` as already deleted."""

    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return undo


def _drain_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                  for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _service_role(ctx, principal: str, actions: list[str], resources: list[str]) -> str:
    """A role ``principal`` may assume, allowed only ``actions`` on ``resources``."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-fhfifo-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=_TAG)["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": actions, "Resource": resources}]}
    iam.put_role_policy(RoleName=name, PolicyName="grant", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_gone(lambda: iam.delete_role_policy(RoleName=name, PolicyName="grant"),
                         "NoSuchEntity"))
    return arn


def _wait_stream_absent(fh, name: str) -> None:
    deadline = time.monotonic() + 240
    while True:
        try:
            fh.describe_delivery_stream(DeliveryStreamName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"delivery stream {name!r} still exists 240 s after its delete")
        time.sleep(2)


def _stream(ctx) -> tuple[str, str]:
    """(name, ARN) of an ACTIVE DirectPut stream writing into a bucket this check owns."""
    s3 = ctx.client("s3")
    fh = ctx.client("firehose")
    bucket = ctx.unique_name("sim2real-xsvc-fhfifo-")
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_gone(lambda: _drain_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": _TAG})
    writer = _service_role(ctx, "firehose.amazonaws.com",
                           ["s3:PutObject", "s3:GetBucketLocation", "s3:ListBucket",
                            "s3:AbortMultipartUpload", "s3:ListBucketMultipartUploads"],
                           [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"])
    name = ctx.unique_name("sim2real-xsvc-fhfifo-")
    config = {"RoleARN": writer, "BucketARN": f"arn:aws:s3:::{bucket}",
              "BufferingHints": {"IntervalInSeconds": 0, "SizeInMBs": 1}}
    for attempt in range(10):
        try:
            arn = fh.create_delivery_stream(DeliveryStreamName=name, DeliveryStreamType="DirectPut",
                                            ExtendedS3DestinationConfiguration=config,
                                            Tags=_TAG)["DeliveryStreamARN"]
            break
        except ClientError as exc:
            # Firehose refuses a role it cannot assume yet; IAM exposes no readiness signal.
            if exc.response["Error"]["Code"] != "InvalidArgumentException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_gone(lambda: (fh.delete_delivery_stream(DeliveryStreamName=name),
                                  _wait_stream_absent(fh, name)), "ResourceNotFoundException"))
    deadline = time.monotonic() + 300
    while True:
        status = fh.describe_delivery_stream(
            DeliveryStreamName=name)["DeliveryStreamDescription"]["DeliveryStreamStatus"]
        if status == "ACTIVE":
            return name, arn
        assert status == "CREATING", f"delivery stream reached {status!r} instead of ACTIVE"
        assert time.monotonic() < deadline, "delivery stream not ACTIVE within 300 s"
        time.sleep(2)


def _passing_client(ctx, topics: list[str], role: str):
    """An SNS client for an identity this check creates that may Subscribe on ``topics`` and pass
    ``role``, as a Firehose subscription requires of its caller."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-fhcaller-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    caller = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                             Tags=_TAG)["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "sns:Subscribe", "Resource": topics},
        {"Effect": "Allow", "Action": "iam:PassRole", "Resource": role}]}
    iam.put_role_policy(RoleName=name, PolicyName="caller", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_gone(lambda: iam.delete_role_policy(RoleName=name, PolicyName="caller"),
                         "NoSuchEntity"))
    sts = ctx.client("sts")
    for attempt in range(10):
        try:
            creds = sts.assume_role(RoleArn=caller, RoleSessionName="subscriber")["Credentials"]
            break
        except ClientError as exc:
            # A new role's trust policy becomes assumable after IAM propagates it.
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    return ctx.client("sns", creds={"aws_access_key_id": creds["AccessKeyId"],
                                    "aws_secret_access_key": creds["SecretAccessKey"],
                                    "aws_session_token": creds["SessionToken"]})


def _subscribe_when_allowed(client, **kwargs) -> str:
    """Subscribe, waiting out propagation of the caller's new identity policy."""
    attempt = 0
    while True:
        try:
            return client.subscribe(**kwargs)["SubscriptionArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AuthorizationError" or attempt >= 9:
                raise
        time.sleep(min(2 ** attempt, 15))
        attempt += 1


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Subscribing a Firehose delivery stream to a FIFO topic is refused and leaves the topic with
    no subscription, while the same stream and role subscribe to a standard topic at once.
    """
    sns = ctx.client("sns")
    fh = ctx.client("firehose")
    stream_name, stream_arn = _stream(ctx)
    role = _service_role(ctx, "sns.amazonaws.com",
                         ["firehose:PutRecord", "firehose:PutRecordBatch",
                          "firehose:DescribeDeliveryStream"], [stream_arn])

    standard = sns.create_topic(Name=ctx.unique_name("sim2real-xsvc-fhstd-"),
                                Tags=_TAG)["TopicArn"]
    ctx.on_cleanup(lambda: sns.delete_topic(TopicArn=standard))
    fifo_name = ctx.unique_name("sim2real-xsvc-fhfifo-") + ".fifo"
    fifo = sns.create_topic(Name=fifo_name, Attributes={"FifoTopic": "true"},
                            Tags=_TAG)["TopicArn"]
    ctx.on_cleanup(lambda: sns.delete_topic(TopicArn=fifo))

    caller = _passing_client(ctx, [standard, fifo], role)
    ok = _subscribe_when_allowed(caller, TopicArn=standard, Protocol="firehose",
                                 Endpoint=stream_arn, Attributes={"SubscriptionRoleArn": role},
                                 ReturnSubscriptionArn=True)
    ctx.on_cleanup(_gone(lambda: sns.unsubscribe(SubscriptionArn=ok), "NotFound"))
    attrs = sns.get_subscription_attributes(SubscriptionArn=ok)["Attributes"]
    assert (attrs.get("Protocol"), attrs.get("PendingConfirmation"),
            attrs.get("Endpoint") == stream_arn) == ("firehose", "false", True), (
        f"the standard-topic control must hold a confirmed firehose subscription to the stream; "
        f"got Protocol {attrs.get('Protocol')!r}, PendingConfirmation "
        f"{attrs.get('PendingConfirmation')!r}, endpoint matches={attrs.get('Endpoint') == stream_arn}")

    got = _refusal(lambda: caller.subscribe(TopicArn=fifo, Protocol="firehose", Endpoint=stream_arn,
                                         Attributes={"SubscriptionRoleArn": role},
                                         ReturnSubscriptionArn=True))
    want = ("InvalidParameter", "Invalid parameter: Invalid protocol type: firehose")
    assert got == want, f"a firehose subscription on a FIFO topic answered {got!r}, expected {want!r}"

    subs = [s for page in sns.get_paginator("list_subscriptions_by_topic").paginate(TopicArn=fifo)
            for s in page["Subscriptions"]]
    assert subs == [], f"the refused subscribe left {len(subs)} subscription(s) on the FIFO topic"

    # Delete the stream here, so its roles and bucket outlive it by a full wait.
    sns.unsubscribe(SubscriptionArn=ok)
    fh.delete_delivery_stream(DeliveryStreamName=stream_name)
    _wait_stream_absent(fh, stream_name)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
