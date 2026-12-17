"""default-bus-rule-arn-from-put-rule-is-the-source-arn-and-a-bus-qualified-form-is-not."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "default-bus-rule-arn-from-put-rule-is-the-source-arn-and-a-bus-qualified-form-is-not"
GROUP = "eventing"
SERVICES = ["events", "s3", "sqs"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on anything but the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_and_delete(s3, bucket: str) -> None:
    pages = s3.get_paginator("list_object_versions").paginate(Bucket=bucket)
    for page in pages:
        doomed = [{"Key": o["Key"], "VersionId": o["VersionId"]}
                  for o in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _queue(ctx, sqs, label: str) -> tuple[str, str]:
    name = ctx.unique_name(f"sim2real-xsvc-{label}-")
    url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"]
    return url, arn


def _admit(sqs, url: str, queue_arn: str, source_arn: str) -> None:
    """Let EventBridge send to the queue only on behalf of ``source_arn``."""
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sqs:SendMessage", "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": source_arn}},
        }],
    }
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})


def _drain(sqs, url: str) -> list:
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
    out = []
    for m in got.get("Messages", []):
        out.append(json.loads(m["Body"]))
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return out


def _upload_until_delivered(s3, sqs, bucket: str, url: str, stem: str,
                            attempts: int = 8, per_attempt_s: float = 20.0):
    """Upload fresh keys until one reaches the queue: (seconds to first arrival, keys, bodies)."""
    keys: list = []
    start = time.monotonic()
    for attempt in range(attempts):
        key = f"{stem}-{attempt}.txt"
        keys.append(key)
        s3.put_object(Bucket=bucket, Key=key, Body=b"payload")
        until = time.monotonic() + per_attempt_s
        while time.monotonic() < until:
            bodies = _drain(sqs, url)
            if bodies:
                return time.monotonic() - start, keys, bodies
    raise AssertionError(f"none of {len(keys)} uploads reached the queue")


@tags("axis:negative-delivery", "cap:c7", "concern:data-plane", "concern:eventing",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """PutRule addressed by the default bus's ARN returns rule/<name>, and that ARN is the SourceArn
    of the S3 event it delivers; a queue policy naming rule/default/<name> admits nothing.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-use-resource-based.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/EventBridge.html
    """
    ev = ctx.client("events")
    s3 = ctx.client("s3")
    sqs = ctx.client("sqs")

    bucket = ctx.unique_name("sim2real-xsvc-arnform-")
    create = {"Bucket": bucket}
    # us-east-1 is the one Region where CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_notification_configuration(
        Bucket=bucket, NotificationConfiguration={"EventBridgeConfiguration": {}})

    exact_url, exact_arn = _queue(ctx, sqs, "exact")
    qualified_url, qualified_arn = _queue(ctx, sqs, "qual")

    default_bus_arn = ev.describe_event_bus(Name="default")["Arn"]
    partition = default_bus_arn.split(":")[1]
    rule = ctx.unique_name("sim2real-xsvc-arnform-")
    pattern = {"source": ["aws.s3"], "detail-type": ["Object Created"],
               "detail": {"bucket": {"name": [bucket]}}}
    rule_arn = ev.put_rule(Name=rule, EventBusName=default_bus_arn,
                           EventPattern=json.dumps(pattern),
                           Tags=[{"Key": "sim2real", "Value": CHECK}])["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: ev.delete_rule(Name=rule), "ResourceNotFoundException"))
    expected = f"arn:{partition}:events:{ctx.region}:{ctx.account}:rule/{rule}"
    assert rule_arn == expected, (
        f"PutRule on the default bus by ARN returned {rule_arn.split(':')[-1]!r}, "
        f"expected 'rule/{rule}'")
    described = ev.describe_rule(Name=rule)
    assert described["Arn"] == rule_arn and described["EventBusName"] == "default", (
        f"DescribeRule by bare name answered bus {described['EventBusName']!r} and a "
        f"{'different' if described['Arn'] != rule_arn else 'matching'} ARN")

    qualified_form = f"arn:{partition}:events:{ctx.region}:{ctx.account}:rule/default/{rule}"
    _admit(sqs, exact_url, exact_arn, rule_arn)
    _admit(sqs, qualified_url, qualified_arn, qualified_form)

    template = '{"rule": "<aws.events.rule-arn>", "key": <key>}'
    targets = [
        {"Id": tid, "Arn": arn,
         "InputTransformer": {"InputPathsMap": {"key": "$.detail.object.key"},
                              "InputTemplate": template}}
        for tid, arn in (("exact", exact_arn), ("qualified", qualified_arn))
    ]
    put = ev.put_targets(Rule=rule, Targets=targets)
    assert put["FailedEntryCount"] == 0, f"PutTargets refused: {put['FailedEntries']!r}"
    ctx.on_cleanup(_teardown(lambda: ev.remove_targets(Rule=rule, Ids=["exact", "qualified"]),
                             "ResourceNotFoundException"))

    latency, first_keys, bodies = _upload_until_delivered(s3, sqs, bucket, exact_url, "first")
    assert all(b["rule"] == rule_arn for b in bodies), (
        f"aws.events.rule-arn rendered {sorted({b['rule'][-80:] for b in bodies})!r}, "
        f"expected the ARN PutRule returned")
    assert {b["key"] for b in bodies} <= set(first_keys), (
        f"delivered keys {sorted(b['key'] for b in bodies)!r} are not among {first_keys!r}")

    window = max(10.0, 3 * latency)
    deadline = time.monotonic() + window
    leaked: list = []
    while time.monotonic() < deadline:
        leaked.extend(_drain(sqs, qualified_url))
    assert leaked == [], (
        f"{len(leaked)} message(s) reached the queue whose policy names rule/default/<name>")

    # Naming the ARN PutRule returned opens the same queue.
    _admit(sqs, qualified_url, qualified_arn, rule_arn)
    _, second_keys, bodies = _upload_until_delivered(s3, sqs, bucket, qualified_url, "second")
    keys = first_keys + second_keys
    assert all(b["rule"] == rule_arn for b in bodies), (
        "the re-admitted queue received a rule-arn other than the one PutRule returned")
    assert {b["key"] for b in bodies} <= set(keys), (
        f"re-admitted queue keys {sorted(b['key'] for b in bodies)!r} are not among {keys!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
