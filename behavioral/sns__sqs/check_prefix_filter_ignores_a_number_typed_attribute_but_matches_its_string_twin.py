"""prefix-filter-ignores-a-number-typed-attribute-but-matches-its-string-twin."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "prefix-filter-ignores-a-number-typed-attribute-but-matches-its-string-twin"
GROUP = "filtering"
SERVICES = ["sns", "sqs"]

_GONE_QUEUE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")
_UUID = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_POLICY = {"code": [{"prefix": "12"}]}
# (DataType, StringValue) -> whether the prefix policy admits it.
_SENDS = {
    ("String", "1234"): True,
    ("String", "12"): True,
    ("String.Array", json.dumps(["9", "120"])): True,
    ("String", "0123"): False,
    ("Number", "1234"): False,
    ("Number", "12"): False,
}


def _teardown(undo, *not_found: str):
    """Run ``undo``; a not-found code means already gone, every other error raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _topic_queue(ctx, sqs, topic_arn: str, tag: str) -> tuple[str, str]:
    """A tagged queue that admits SendMessage from ``topic_arn`` only; returns (url, arn)."""
    qname = ctx.unique_name(f"sim2real-xsvc-{tag}-")
    url = sqs.create_queue(QueueName=qname, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), *_GONE_QUEUE))
    assert re.fullmatch(rf"https?://[^/]+/{ctx.account}/{re.escape(qname)}", url), (
        f"CreateQueue returned QueueUrl {url!r}, not a URL ending /{ctx.account}/{qname}")
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]
    assert re.fullmatch(
        rf"arn:[^:]+:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(qname)}", arn), (
        f"GetQueueAttributes returned QueueArn {arn!r} for queue {qname}")
    grant = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "sns.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}},
        }],
    }
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(grant)})
    return url, arn


def _attach(ctx, sns, topic_arn: str, queue_arn: str, extra: dict) -> str:
    """Subscribe the queue with raw delivery plus ``extra``; returns the subscription ARN."""
    sub = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn,
                        Attributes={"RawMessageDelivery": "true", **extra},
                        ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda s=sub: sns.unsubscribe(SubscriptionArn=s), "NotFound"))
    assert re.fullmatch(rf"{re.escape(topic_arn)}:{_UUID}", sub), (
        f"Subscribe returned SubscriptionArn {sub!r}, not the topic ARN plus a UUID")
    return sub


def _drain(sqs, url: str) -> set[str]:
    """Bodies of one short receive; every message read is deleted."""
    msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                               WaitTimeSeconds=1).get("Messages", [])
    for m in msgs:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return {m["Body"] for m in msgs}


def _send(sns, topic_arn: str, body: str, data_type: str, value: str) -> None:
    sns.publish(TopicArn=topic_arn, Message=body,
                MessageAttributes={"code": {"DataType": data_type, "StringValue": value}})


def _until_live(ctx, sns, sqs, topic_arn: str, url: str) -> None:
    """Publish an admitted value until the filtered queue holds one, so the filter is in force."""
    for attempt in range(8):
        probe = ctx.unique_name(f"live{attempt}-")
        _send(sns, topic_arn, probe, "String", "12-live")
        stop = time.monotonic() + 15
        while time.monotonic() < stop:
            if probe in _drain(sqs, url):
                return
    raise AssertionError("the filtered subscription never delivered an admitted value")


@tags("axis:negative-delivery", "cap:c7", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """`{"prefix": "12"}` admits String 1234, String 12 and a String.Array holding 120, and
    withholds Number 1234 and Number 12: string operators compare String-typed attributes only.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/string-value-matching.html
    Reference: https://docs.aws.amazon.com/sns/latest/dg/subscription-filter-policy-constraints.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    topic_name = ctx.unique_name("sim2real-xsvc-pnum-")
    topic_arn = sns.create_topic(Name=topic_name,
                                 Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))
    assert re.fullmatch(
        rf"arn:[^:]+:sns:{re.escape(ctx.region)}:{ctx.account}:{re.escape(topic_name)}",
        topic_arn), f"CreateTopic returned TopicArn {topic_arn!r} for topic {topic_name}"

    kept_url, kept_arn = _topic_queue(ctx, sqs, topic_arn, "pfx")
    all_url, all_arn = _topic_queue(ctx, sqs, topic_arn, "all")
    sub = _attach(ctx, sns, topic_arn, kept_arn, {"FilterPolicy": json.dumps(_POLICY)})
    _attach(ctx, sns, topic_arn, all_arn, {})

    stored = sns.get_subscription_attributes(SubscriptionArn=sub)["Attributes"]
    assert json.loads(stored["FilterPolicy"]) == _POLICY, (
        f"the subscription holds FilterPolicy {stored['FilterPolicy']!r}, expected {_POLICY!r}")

    _until_live(ctx, sns, sqs, topic_arn, kept_url)

    labels = {ctx.unique_name("p-"): send for send in _SENDS}
    admitted = {m for m, send in labels.items() if _SENDS[send]}
    began = time.monotonic()
    for marker, (data_type, value) in labels.items():
        _send(sns, topic_arn, marker, data_type, value)

    got_all: set[str] = set()
    got_kept: set[str] = set()
    while got_all != set(labels) or not admitted <= got_kept:
        if time.monotonic() - began > 120:
            raise AssertionError(
                f"after 120 s the unfiltered queue held {len(got_all)}/{len(labels)} and the "
                f"filtered queue {len(got_kept & admitted)}/{len(admitted)} admitted markers")
        got_all |= _drain(sqs, all_url) & set(labels)
        got_kept |= _drain(sqs, kept_url) & set(labels)
    lag = time.monotonic() - began

    # Keep reading past three unfiltered-path latencies so a late withheld value is caught.
    hold = time.monotonic() + max(10.0, 3 * lag)
    while time.monotonic() < hold:
        got_kept |= _drain(sqs, kept_url) & set(labels)

    delivered = sorted(labels[m] for m in got_kept)
    expected = sorted(send for send, ok in _SENDS.items() if ok)
    assert delivered == expected, (
        f"the prefix policy delivered {delivered!r}; expected exactly {expected!r}")
    assert got_all == set(labels), (
        f"the unfiltered subscription received {len(got_all)} of {len(labels)} publishes")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
