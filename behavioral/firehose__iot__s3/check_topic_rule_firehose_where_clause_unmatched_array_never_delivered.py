"""topic-rule-firehose-where-clause-unmatched-array-never-delivered."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "topic-rule-firehose-where-clause-unmatched-array-never-delivered"
GROUP = "rule-firehose-action"
SERVICES = ["firehose", "iot", "s3"]

_TAG = "iot-firehose-where-filter"
_ELEMENTS = 3


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(read, done, *, budget_s: float, what: str):
    """Poll ``read()`` every 2 s until ``done(value)``; raise naming the last value on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _delete_stream_and_wait(fh, name: str, budget_s: float = 45.0) -> None:
    """Delete the stream and wait until it is gone, so its role outlives it."""
    try:
        fh.delete_delivery_stream(DeliveryStreamName=name, AllowForceDelete=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            fh.describe_delivery_stream(DeliveryStreamName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"delivery stream {name!r} still present {budget_s:.0f}s after delete")
        time.sleep(2)


def _role(ctx, iam, service: str, statement: dict) -> str:
    name = ctx.unique_name("sim2real-xsvc-iotfh-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": service},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
            }
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": _TAG}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"CreateRole returned an ARN not of the form arn:<partition>:iam::<account>:role/<name>: {arn!r}"
    )
    iam.put_role_policy(
        RoleName=name,
        PolicyName="access",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [statement]}),
    )
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="access"), "NoSuchEntity")
    )
    return arn


def _retry_propagation(fn, *, what: str):
    """Call ``fn`` while a new role is still propagating; at most 10 attempts with backoff."""
    last = None
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in ("InvalidArgumentException", "InvalidRequestException"):
                raise
            last = exc
            time.sleep(min(2.0 * 1.6**attempt, 15.0))
    raise AssertionError(f"{what}: {last!r}")


def _delivered_lines(s3, bucket: str) -> list[str]:
    lines = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            body = s3.get_object(Bucket=bucket, Key=obj["Key"])["Body"].read().decode()
            lines.extend(line for line in body.split("\n") if line.strip())
    return lines


def _parsed(lines: list[str]) -> list:
    return [json.loads(line) for line in lines]


@tags(
    "axis:negative-delivery",
    "cap:c3",
    "concern:data-plane",
    "concern:eventing",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A batch-mode firehose rule delivers no element of an array whose message fails the rule's
    WHERE clause, while a matching message sent just after it lands; the same array then lands once
    its message matches.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/kinesis-firehose-rule-action.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    fh = ctx.client("firehose")
    iot = ctx.client("iot")
    data = ctx.client("iot-data")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    bucket = ctx.unique_name("sim2real-xsvc-iotwh-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": _TAG}]})

    delivery_role = _role(
        ctx,
        iam,
        "firehose.amazonaws.com",
        {
            "Effect": "Allow",
            "Action": ["s3:GetBucketLocation", "s3:ListBucket", "s3:PutObject",
                       "s3:AbortMultipartUpload", "s3:ListBucketMultipartUploads"],
            "Resource": [f"arn:{partition}:s3:::{bucket}", f"arn:{partition}:s3:::{bucket}/*"],
        },
    )
    stream = ctx.unique_name("sim2real-xsvc-iotwh-")
    _retry_propagation(
        lambda: fh.create_delivery_stream(
            DeliveryStreamName=stream,
            DeliveryStreamType="DirectPut",
            ExtendedS3DestinationConfiguration={
                "RoleARN": delivery_role,
                "BucketARN": f"arn:{partition}:s3:::{bucket}",
                "BufferingHints": {"SizeInMBs": 1, "IntervalInSeconds": 0},
            },
            Tags=[{"Key": "sim2real", "Value": _TAG}],
        ),
        what="CreateDeliveryStream never accepted the new delivery role",
    )
    ctx.on_cleanup(lambda: _delete_stream_and_wait(fh, stream))
    status = _until(
        lambda: fh.describe_delivery_stream(DeliveryStreamName=stream)["DeliveryStreamDescription"][
            "DeliveryStreamStatus"
        ],
        lambda s: s in ("ACTIVE", "CREATING_FAILED"),
        budget_s=240,
        what="delivery stream did not become ACTIVE",
    )
    assert status == "ACTIVE", f"delivery stream ended {status!r}, expected ACTIVE"
    stream_arn = fh.describe_delivery_stream(DeliveryStreamName=stream)[
        "DeliveryStreamDescription"
    ]["DeliveryStreamARN"]
    assert re.fullmatch(
        rf"arn:[^:]+:firehose:{re.escape(ctx.region)}:{ctx.account}:deliverystream/{re.escape(stream)}",
        stream_arn,
    ), f"DeliveryStreamARN is not arn:<partition>:firehose:<region>:<account>:deliverystream/<name>: {stream_arn!r}"

    rule_role = _role(
        ctx,
        iam,
        "iot.amazonaws.com",
        {"Effect": "Allow", "Action": "firehose:PutRecordBatch", "Resource": stream_arn},
    )
    topic = ctx.unique_name("sim2real/iotwh/")
    rule = ctx.unique_name("sim2real_iotwh_").replace("-", "_")
    _retry_propagation(
        lambda: iot.create_topic_rule(
            ruleName=rule,
            topicRulePayload={
                "sql": f"SELECT VALUE readings FROM '{topic}' WHERE route = 'archive'",
                "awsIotSqlVersion": "2016-03-23",
                "ruleDisabled": False,
                "actions": [
                    {
                        "firehose": {
                            "roleArn": rule_role,
                            "deliveryStreamName": stream,
                            "batchMode": True,
                            "separator": "\n",
                        }
                    }
                ],
            },
            tags=f"sim2real={_TAG}",
        ),
        what="CreateTopicRule never accepted the new rule role",
    )
    ctx.on_cleanup(_teardown(lambda: iot.delete_topic_rule(ruleName=rule), "ResourceNotFoundException"))

    def tokens() -> set[str]:
        return {x["token"] for x in _parsed(_delivered_lines(s3, bucket))
                if isinstance(x, dict) and "token" in x}

    def publish(token: str, route: str) -> None:
        elements = [{"token": token, "seq": i} for i in range(_ELEMENTS)]
        data.publish(topic=topic, qos=1,
                     payload=json.dumps({"route": route, "readings": elements}).encode())

    # Positive control: a matching message lands once the new rule is matching; measure it.
    warm = None
    for attempt in range(8):
        token = f"warm{attempt}-{ctx.unique_name('w')}"
        publish(token, "archive")
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            if any(t.startswith("warm") for t in tokens()):
                warm = token
                break
            time.sleep(2)
        if warm is not None:
            break
    assert warm is not None, f"no matching array reached s3://{bucket}; the rule never delivered"

    # The unmatched message goes first, then a matching one on the same rule as the barrier.
    dropped = f"drop-{ctx.unique_name('d')}"
    barrier = f"barrier-{ctx.unique_name('b')}"
    sent_at = time.monotonic()
    publish(dropped, "discard")
    publish(barrier, "archive")
    _until(tokens, lambda seen: barrier in seen, budget_s=180,
           what="the matching message sent after the unmatched one never arrived")
    latency = time.monotonic() - sent_at
    window = max(10.0, 3.0 * latency)
    hold_until = time.monotonic() + window
    leaked: set[str] = set()
    while time.monotonic() < hold_until:
        leaked |= tokens() & {dropped}
        time.sleep(2)
    assert leaked == set(), (
        f"elements of the message failing the WHERE clause were delivered: {sorted(leaked)!r}"
    )

    # Repair the one broken thing: the same array under the matching route lands.
    publish(dropped, "archive")
    seen = _until(tokens, lambda s: dropped in s, budget_s=180,
                  what="the array once its message matched never arrived")
    assert dropped in seen, f"token {dropped!r} absent after the matching publish: {sorted(seen)!r}"

    iot.delete_topic_rule(ruleName=rule)
    _delete_stream_and_wait(fh, stream, budget_s=240.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
