"""raw-delivery-switched-on-a-live-firehose-subscription-unwraps-later-records."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "raw-delivery-switched-on-a-live-firehose-subscription-unwraps-later-records"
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
    name = ctx.unique_name("sim2real-xsvc-fhtoggle-")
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
    bucket = ctx.unique_name("sim2real-xsvc-fhtoggle-")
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


def _first(s3, bucket: str, cache: dict, match, budget_s: float):
    """The first document ``match`` accepts, polled for ``budget_s``; None when none arrives."""
    deadline = time.monotonic() + budget_s
    while True:
        hits = [d for d in _documents(s3, bucket, cache) if match(d)]
        if hits:
            return hits[0]
        if time.monotonic() > deadline:
            return None
        time.sleep(2)


def _body_of(doc: dict):
    """The published document an envelope record carries, or None for any other record."""
    try:
        return json.loads(doc["Message"]) if doc.get("Type") == "Notification" else None
    except (KeyError, TypeError, ValueError):
        return None


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:eventing",
      "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """Turning RawMessageDelivery on for a live Firehose subscription changes what reaches the
    bucket: the earlier publish stays a full SNS envelope, a later one lands as the bare body.
    """
    sns = ctx.client("sns")
    s3 = ctx.client("s3")
    fh = ctx.client("firehose")
    bucket = _bucket(ctx)
    stream_name = ctx.unique_name("sim2real-xsvc-fhtoggle-")
    stream_ref = f"arn:aws:firehose:{ctx.region}:{ctx.account}:deliverystream/{stream_name}"
    # The subscription role exists before the stream so it has propagated by the first publish.
    role = _service_role(ctx, "sns.amazonaws.com",
                         ["firehose:PutRecord", "firehose:PutRecordBatch",
                          "firehose:DescribeDeliveryStream"], [stream_ref])
    topic = sns.create_topic(Name=ctx.unique_name("sim2real-xsvc-fhtoggle-"),
                             Tags=_TAG)["TopicArn"]
    ctx.on_cleanup(lambda: sns.delete_topic(TopicArn=topic))
    stream_arn = _stream(ctx, bucket, stream_name)
    caller = _passing_client(ctx, topic, role)
    sub = _subscribe_when_allowed(caller, TopicArn=topic, Protocol="firehose",
                                  Endpoint=stream_arn, Attributes={"SubscriptionRoleArn": role},
                                  ReturnSubscriptionArn=True)
    ctx.on_cleanup(_gone(lambda: sns.unsubscribe(SubscriptionArn=sub), "NotFound"))
    cache: dict = {}

    wrapped = None
    for _ in range(8):
        doc = {"phase": "wrapped", "token": ctx.unique_name("t-")}
        sns.publish(TopicArn=topic, Message=json.dumps(doc), Subject="before the switch",
                    MessageAttributes={"stage": {"DataType": "String", "StringValue": "one"}})
        rec = _first(s3, bucket, cache, lambda d, want=doc: _body_of(d) == want, 30)
        if rec is not None:
            wrapped = (doc, rec)
            break
    assert wrapped is not None, "no envelope record reached the bucket after 8 publishes"
    doc, rec = wrapped
    assert (rec.get("Type"), rec.get("TopicArn"), rec.get("Subject"), "token" in rec) == (
        "Notification", topic, "before the switch", False), (
        f"before the switch a record must be the SNS envelope; got Type {rec.get('Type')!r}, "
        f"Subject {rec.get('Subject')!r}, topic matches={rec.get('TopicArn') == topic}, "
        f"top-level keys {sorted(rec)!r}")
    assert rec.get("MessageAttributes") == {"stage": {"Type": "String", "Value": "one"}}, (
        f"the envelope carries MessageAttributes {rec.get('MessageAttributes')!r}")

    sns.set_subscription_attributes(SubscriptionArn=sub, AttributeName="RawMessageDelivery",
                                    AttributeValue="true")
    flag = sns.get_subscription_attributes(SubscriptionArn=sub)["Attributes"].get(
        "RawMessageDelivery")
    assert flag == "true", f"RawMessageDelivery reads {flag!r} after it was set to 'true'"

    bare = None
    for _ in range(8):
        later = {"phase": "bare", "token": ctx.unique_name("t-")}
        sns.publish(TopicArn=topic, Message=json.dumps(later), Subject="after the switch",
                    MessageAttributes={"stage": {"DataType": "String", "StringValue": "two"}})
        found = _first(s3, bucket, cache, lambda d, want=later: d == want, 30)
        if found is not None:
            bare = found
            break
    assert bare is not None, "no bare-body record reached the bucket after 8 publishes"
    assert set(bare) == {"phase", "token"}, (
        f"a raw record must be the published document alone; it has keys {sorted(bare)!r}")
    still = [d for d in _documents(s3, bucket, cache) if _body_of(d) == doc]
    subjects = [d.get("Subject") for d in still]
    assert subjects and set(subjects) == {"before the switch"}, (
        f"the record written before the switch must remain an envelope; its copies carry "
        f"subjects {subjects!r}")

    # Delete the stream here, so its roles and bucket outlive it by a full wait.
    sns.unsubscribe(SubscriptionArn=sub)
    fh.delete_delivery_stream(DeliveryStreamName=stream_name)
    _wait_stream_absent(fh, stream_name)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
