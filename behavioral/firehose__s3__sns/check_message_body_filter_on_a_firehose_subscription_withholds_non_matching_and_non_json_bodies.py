"""message-body-filter-on-a-firehose-subscription-withholds-non-matching-and-non-json-bodies."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "message-body-filter-on-a-firehose-subscription-withholds-non-matching-and-non-json-bodies"
GROUP = "firehose-delivery"
SERVICES = ["firehose", "s3", "sns"]


_TAG = [{"Key": "sim2real", "Value": CHECK}]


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
    name = ctx.unique_name("sim2real-xsvc-fhbody-")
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


def _bucket(ctx) -> str:
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-xsvc-fhbody-")
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_gone(lambda: _drain_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": _TAG})
    return bucket


def _stream(ctx, bucket: str, name: str) -> str:
    """The ARN of ACTIVE DirectPut stream ``name``, writing unbuffered under ``out/``."""
    fh = ctx.client("firehose")
    writer = _service_role(ctx, "firehose.amazonaws.com",
                           ["s3:PutObject", "s3:GetBucketLocation", "s3:ListBucket",
                            "s3:AbortMultipartUpload", "s3:ListBucketMultipartUploads"],
                           [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"])
    config = {"RoleARN": writer, "BucketARN": f"arn:aws:s3:::{bucket}", "Prefix": "out/",
              "ErrorOutputPrefix": "failed/",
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
            return arn
        assert status == "CREATING", f"delivery stream reached {status!r} instead of ACTIVE"
        assert time.monotonic() < deadline, "delivery stream not ACTIVE within 300 s"
        time.sleep(2)


def _passing_client(ctx, topic: str, role: str):
    """An SNS client for an identity this check creates that may Subscribe on ``topic`` and pass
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
        {"Effect": "Allow", "Action": "sns:Subscribe", "Resource": topic},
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


def _documents(s3, bucket: str, cache: dict) -> list[dict]:
    """Every JSON document in the objects under ``out/``; ``cache`` keeps objects already read."""
    decoder = json.JSONDecoder()
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix="out/"):
        for obj in page.get("Contents", []):
            if obj["Key"] in cache:
                continue
            text = s3.get_object(Bucket=bucket, Key=obj["Key"])["Body"].read().decode("utf-8")
            docs, pos = [], 0
            while True:
                while pos < len(text) and text[pos].isspace():
                    pos += 1
                if pos >= len(text):
                    break
                try:
                    doc, pos = decoder.raw_decode(text, pos)
                except ValueError:
                    docs.append({"undecodable": text[pos:pos + 120]})
                    break
                docs.append(doc)
            cache[obj["Key"]] = docs
    return [d for docs in cache.values() for d in docs]


def _tokens(s3, bucket: str, cache: dict) -> list:
    return [d.get("token", d.get("undecodable")) for d in _documents(s3, bucket, cache)]


@tags("axis:negative-delivery", "cap:c2", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Firehose subscription filtering on the message body writes a matching JSON body to the
    bucket and never a JSON body that does not match or a body that is not JSON at all.
    """
    sns = ctx.client("sns")
    s3 = ctx.client("s3")
    fh = ctx.client("firehose")
    bucket = _bucket(ctx)
    stream_name = ctx.unique_name("sim2real-xsvc-fhbody-")
    stream_ref = f"arn:aws:firehose:{ctx.region}:{ctx.account}:deliverystream/{stream_name}"
    # The subscription role exists before the stream so it has propagated by the first publish.
    role = _service_role(ctx, "sns.amazonaws.com",
                         ["firehose:PutRecord", "firehose:PutRecordBatch",
                          "firehose:DescribeDeliveryStream"], [stream_ref])
    topic = sns.create_topic(Name=ctx.unique_name("sim2real-xsvc-fhbody-"), Tags=_TAG)["TopicArn"]
    ctx.on_cleanup(lambda: sns.delete_topic(TopicArn=topic))
    stream_arn = _stream(ctx, bucket, stream_name)
    caller = _passing_client(ctx, topic, role)
    sub = _subscribe_when_allowed(
        caller, TopicArn=topic, Protocol="firehose", Endpoint=stream_arn,
        Attributes={"SubscriptionRoleArn": role, "RawMessageDelivery": "true",
                    "FilterPolicyScope": "MessageBody",
                    "FilterPolicy": json.dumps({"kind": ["keep"]})},
        ReturnSubscriptionArn=True)
    ctx.on_cleanup(_gone(lambda: sns.unsubscribe(SubscriptionArn=sub), "NotFound"))
    attrs = sns.get_subscription_attributes(SubscriptionArn=sub)["Attributes"]
    assert attrs.get("FilterPolicyScope") == "MessageBody", (
        f"FilterPolicyScope reads {attrs.get('FilterPolicyScope')!r}, expected 'MessageBody'")
    cache: dict = {}

    # A matching body first proves the path delivers before any absence is judged.
    warm: set = set()
    ready = False
    for _ in range(8):
        token = ctx.unique_name("warm-")
        warm.add(token)
        sns.publish(TopicArn=topic, Message=json.dumps({"kind": "keep", "token": token}))
        deadline = time.monotonic() + 30
        while not ready and time.monotonic() < deadline:
            ready = token in _tokens(s3, bucket, cache)
            if not ready:
                time.sleep(2)
        if ready:
            break
    assert ready, "no matching body reached the bucket after 8 publishes"

    dropped = ctx.unique_name("drop-")
    sns.publish(TopicArn=topic, Message=json.dumps({"kind": "drop", "token": dropped}))
    plain = ctx.unique_name("plain-")
    sns.publish(TopicArn=topic, Message=f"kind keep token {plain}")
    kept = ctx.unique_name("keep-")
    started = time.monotonic()
    sns.publish(TopicArn=topic, Message=json.dumps({"kind": "keep", "token": kept}))
    while kept not in _tokens(s3, bucket, cache):
        assert time.monotonic() - started < 180, "the matching body never reached the bucket"
        time.sleep(2)
    latency = time.monotonic() - started

    # Hold for three times the matching body's latency so a late filtered-out record is caught.
    window_end = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < window_end:
        seen = _tokens(s3, bucket, cache)
        assert dropped not in seen, "a JSON body the filter policy rejects reached the bucket"
        assert not any(plain in str(t) for t in seen), "a body that is not JSON reached the bucket"
        time.sleep(2)
    seen = _tokens(s3, bucket, cache)
    stray = sorted(str(t) for t in set(seen) - warm - {kept})
    assert kept in seen and not stray, (
        f"the bucket must hold only matching bodies; {len(stray)} other record(s): {stray[:3]!r}")

    # Delete the stream here, so its roles and bucket outlive it by a full wait.
    sns.unsubscribe(SubscriptionArn=sub)
    fh.delete_delivery_stream(DeliveryStreamName=stream_name)
    _wait_stream_absent(fh, stream_name)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
