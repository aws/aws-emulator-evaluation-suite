"""fifo-topic-firehose-subscription-rejected."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-topic-firehose-subscription-rejected"
GROUP = "firehose-subscription"
SERVICES = ["firehose", "iam", "s3", "sns"]

_TAG = [{"Key": "sim2real", "Value": CHECK}]
_UUID = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _undo(fn, *gone: str):
    """Cleanup running ``fn``; only the resource's own not-found codes count as already gone."""
    def run_it() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise
    return run_it


def _make_role(ctx, principal: str, actions: list[str], resources: list[str]) -> tuple[str, str]:
    """(name, ARN) of a new role ``principal`` may assume, holding one inline allow statement."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-fhfifo-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=_TAG)["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="grant", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": actions, "Resource": resources}]}))
    ctx.on_cleanup(_undo(lambda: iam.delete_role_policy(RoleName=name, PolicyName="grant"),
                         "NoSuchEntity"))
    return name, arn


def _purge_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        objs = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if objs:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
    s3.delete_bucket(Bucket=bucket)


def _stream_gone(fh, name: str) -> None:
    """Delete the stream and wait until Firehose no longer describes it."""
    try:
        fh.delete_delivery_stream(DeliveryStreamName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 180
    while True:
        try:
            fh.describe_delivery_stream(DeliveryStreamName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"delivery stream {name} still described 180 s after its delete")
        time.sleep(2)


def _open_stream(ctx, bucket: str) -> tuple[str, str]:
    """(name, ARN) of an ACTIVE DirectPut stream writing unbuffered into ``bucket``."""
    fh = ctx.client("firehose")
    _, role_arn = _make_role(ctx, "firehose.amazonaws.com",
                             ["s3:PutObject", "s3:GetBucketLocation", "s3:ListBucket",
                              "s3:AbortMultipartUpload", "s3:ListBucketMultipartUploads"],
                             [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"])
    name = ctx.unique_name("sim2real-xsvc-fhfifo-")
    config = {"RoleARN": role_arn, "BucketARN": f"arn:aws:s3:::{bucket}", "Prefix": "out/",
              "ErrorOutputPrefix": "failed/",
              "BufferingHints": {"SizeInMBs": 1, "IntervalInSeconds": 0}}
    for attempt in range(10):
        try:
            arn = fh.create_delivery_stream(DeliveryStreamName=name, DeliveryStreamType="DirectPut",
                                            ExtendedS3DestinationConfiguration=config,
                                            Tags=_TAG)["DeliveryStreamARN"]
            break
        except ClientError as exc:
            # Firehose cannot assume a role IAM has not finished propagating.
            if exc.response["Error"]["Code"] != "InvalidArgumentException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(lambda: _stream_gone(fh, name))
    assert re.fullmatch(rf"arn:aws:firehose:{ctx.region}:{ctx.account}:deliverystream/{re.escape(name)}",
                        arn), "CreateDeliveryStream returned an ARN not shaped " \
        "arn:aws:firehose:<region>:<account>:deliverystream/<name>"
    deadline = time.monotonic() + 300
    while True:
        desc = fh.describe_delivery_stream(DeliveryStreamName=name)["DeliveryStreamDescription"]
        if desc["DeliveryStreamStatus"] == "ACTIVE":
            return name, arn
        assert desc["DeliveryStreamStatus"] == "CREATING" and time.monotonic() < deadline, (
            f"delivery stream reached {desc['DeliveryStreamStatus']!r}, expected ACTIVE")
        time.sleep(2)


def _stored_envelopes(s3, bucket: str) -> list[dict]:
    """Every JSON envelope the stream has written under its prefix, one per line."""
    found: list[dict] = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix="out/"):
        for obj in page.get("Contents", []):
            text = s3.get_object(Bucket=bucket, Key=obj["Key"])["Body"].read().decode("utf-8")
            found.extend(json.loads(line) for line in text.splitlines() if line.strip())
    return found


def _wait_stored(s3, bucket: str, message_ids, budget_s: float) -> list[dict]:
    """Stored envelopes whose MessageId is in ``message_ids``, once any appears or the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        hits = [e for e in _stored_envelopes(s3, bucket) if e.get("MessageId") in message_ids]
        if hits or time.monotonic() > deadline:
            return hits
        time.sleep(2)


def _refusal(fn) -> tuple[str, str]:
    """(Code, Message) of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {got!r}")


def _firehose_endpoints(sns, topic: str) -> list[str]:
    found = []
    for page in sns.get_paginator("list_subscriptions_by_topic").paginate(TopicArn=topic):
        found.extend(s["Endpoint"] for s in page["Subscriptions"] if s["Protocol"] == "firehose")
    return found


def _await_unsubscribed(sns, topic: str, sub: str) -> None:
    """Wait until ``topic`` no longer lists ``sub``; a listing may trail the Unsubscribe call."""
    deadline = time.monotonic() + 60
    while True:
        listed = [s["SubscriptionArn"]
                  for page in sns.get_paginator("list_subscriptions_by_topic").paginate(TopicArn=topic)
                  for s in page["Subscriptions"]]
        if sub not in listed:
            return
        assert time.monotonic() < deadline, "the topic still lists the subscription 60 s after Unsubscribe"
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A FIFO topic refuses a firehose subscription with InvalidParameter and lists none, while the
    identical subscription on a standard topic is accepted and writes its notification to S3.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/prereqs-kinesis-data-firehose.html
    """
    sns = ctx.client("sns")
    s3 = ctx.client("s3")
    fh = ctx.client("firehose")

    bucket = ctx.unique_name("sim2real-xsvc-fhfifo-")
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_undo(lambda: _purge_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": _TAG})
    stream_name, stream_arn = _open_stream(ctx, bucket)
    _, writer_arn = _make_role(ctx, "sns.amazonaws.com",
                               ["firehose:PutRecord", "firehose:PutRecordBatch",
                                "firehose:DescribeDeliveryStream"], [stream_arn])

    fifo_name = ctx.unique_name("sim2real-xsvc-fhfifo-") + ".fifo"
    fifo = sns.create_topic(Name=fifo_name, Attributes={"FifoTopic": "true"}, Tags=_TAG)["TopicArn"]
    ctx.on_cleanup(_undo(lambda: sns.delete_topic(TopicArn=fifo), "NotFound"))
    assert re.fullmatch(rf"arn:aws:sns:{ctx.region}:{ctx.account}:{re.escape(fifo_name)}", fifo), (
        "CreateTopic returned a FIFO topic ARN not shaped arn:aws:sns:<region>:<account>:<name>.fifo")
    standard_name = ctx.unique_name("sim2real-xsvc-fhfifo-")
    standard = sns.create_topic(Name=standard_name, Tags=_TAG)["TopicArn"]
    ctx.on_cleanup(_undo(lambda: sns.delete_topic(TopicArn=standard), "NotFound"))
    assert re.fullmatch(rf"arn:aws:sns:{ctx.region}:{ctx.account}:{re.escape(standard_name)}",
                        standard), (
        "CreateTopic returned a standard topic ARN not shaped arn:aws:sns:<region>:<account>:<name>")

    def subscribe(topic: str):
        return sns.subscribe(TopicArn=topic, Protocol="firehose", Endpoint=stream_arn,
                             Attributes={"SubscriptionRoleArn": writer_arn},
                             ReturnSubscriptionArn=True)["SubscriptionArn"]

    for attempt in range(10):
        try:
            sub = subscribe(standard)
            break
        except ClientError as exc:
            # Until IAM propagates the new role, PassRole is refused and SNS cannot assume it.
            err = exc.response["Error"]
            settling = err["Code"] == "AuthorizationError" or (
                err["Code"] == "InvalidParameter"
                and err["Message"].endswith("is not a valid role to be assumed by SNS"))
            if not settling or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_undo(lambda: sns.unsubscribe(SubscriptionArn=sub), "NotFound"))
    assert re.fullmatch(re.escape(standard) + ":" + _UUID, sub), (
        "Subscribe returned a subscription ARN not shaped <topic ARN>:<uuid>")

    got = _refusal(lambda: subscribe(fifo))
    assert got == ("InvalidParameter", "Invalid parameter: Invalid protocol type: firehose"), (
        f"a firehose subscription on a FIFO topic gave {got!r}")
    assert _firehose_endpoints(sns, fifo) == [], "the refused subscription is listed on the FIFO topic"
    assert _firehose_endpoints(sns, standard) == [stream_arn], (
        f"the standard topic lists firehose endpoints {len(_firehose_endpoints(sns, standard))}, expected the stream once")

    # The new roles propagate with no observable signal, and Firehose may hold back records it
    # could not yet write: publish until any of the probes lands.
    bodies: dict[str, str] = {}
    for _ in range(12):
        body = json.dumps({"order": str(uuid.uuid4())})
        mid = sns.publish(TopicArn=standard, Message=body)["MessageId"]
        assert re.fullmatch(_UUID, mid), "Publish returned a MessageId that is not a lowercase UUID"
        bodies[mid] = body
        stored = _wait_stored(s3, bucket, bodies, 30)
        if stored:
            break
    else:
        raise AssertionError("no notification reached the stream's bucket within 12 publishes")
    landed = {e["MessageId"] for e in stored}
    got = sorted((e.get("Type"), e.get("TopicArn"), e.get("Message"), e["MessageId"]) for e in stored)
    assert got == sorted(("Notification", standard, bodies[m], m) for m in landed), (
        f"the standard topic's subscription must write each notification once with its own body; "
        f"found {stored!r}")

    sns.unsubscribe(SubscriptionArn=sub)
    _await_unsubscribed(sns, standard, sub)
    _stream_gone(fh, stream_name)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
