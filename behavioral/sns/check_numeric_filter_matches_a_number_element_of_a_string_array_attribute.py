"""numeric-filter-matches-a-number-element-of-a-string-array-attribute."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "numeric-filter-matches-a-number-element-of-a-string-array-attribute"
GROUP = "message-filtering"
SERVICES = ["sns", "sqs"]

_QUEUE_GONE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")
_SUB_GONE = ("NotFound",)

# (DataType, StringValue) of the "level" attribute per publish label, against level > 10.
_LEVELS = {
    "array_one_above": ("String.Array", "[5, 20]"),
    "array_float_above": ("String.Array", '["low", 10.5]'),
    "array_all_below": ("String.Array", "[5, 6]"),
    "array_quoted_number": ("String.Array", '["20"]'),
    "array_at_bound": ("String.Array", "[10]"),
    "number_above": ("Number", "20"),
}
_ADMITTED = {"array_one_above", "array_float_above", "number_above"}


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` that tolerates only the resource's own not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _topic_queue(ctx, sqs, topic_arn, label):
    """A queue only ``topic_arn`` may send to, returned as (url, arn)."""
    url = sqs.create_queue(QueueName=ctx.unique_name(f"sim2real-sns-numarr-{label}-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), *_QUEUE_GONE))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    statement = {"Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
                 "Action": "sqs:SendMessage", "Resource": arn,
                 "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}}}
    sqs.set_queue_attributes(QueueUrl=url, Attributes={
        "Policy": json.dumps({"Version": "2012-10-17", "Statement": [statement]})})
    return url, arn


def _receive_bodies(sqs, url):
    """Raw bodies of one receive, each deleted once read."""
    batch = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
    bodies = []
    for msg in batch.get("Messages", []):
        bodies.append(msg["Body"])
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return bodies


def _await_bodies(sqs, url, expected, budget_s):
    """Bodies read until ``expected`` is a subset; a budget overrun raises naming what is missing."""
    got = []
    give_up = time.monotonic() + budget_s
    while not expected <= set(got):
        if time.monotonic() > give_up:
            raise AssertionError(f"after {budget_s}s still missing {sorted(expected - set(got))}; "
                                 f"received {sorted(got)}")
        got.extend(_receive_bodies(sqs, url))
    return got


@tags("axis:negative-delivery", "cap:c7", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A numeric filter admits a String.Array attribute when one unquoted number in the array
    satisfies it, and withholds arrays whose numbers miss it or whose only match is a quoted string.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/sns-message-attributes.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    topic = sns.create_topic(Name=ctx.unique_name("sim2real-sns-numarr-"),
                             Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(lambda t=topic: sns.delete_topic(TopicArn=t))

    all_url, all_arn = _topic_queue(ctx, sqs, topic, "all")
    flt_url, flt_arn = _topic_queue(ctx, sqs, topic, "flt")
    policy = {"level": [{"numeric": [">", 10]}]}
    filtered_sub = None
    for arn, attrs in ((all_arn, {"RawMessageDelivery": "true"}),
                       (flt_arn, {"RawMessageDelivery": "true", "FilterPolicy": json.dumps(policy)})):
        sub = sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=arn, Attributes=attrs,
                            ReturnSubscriptionArn=True)["SubscriptionArn"]
        ctx.on_cleanup(_teardown(lambda s=sub: sns.unsubscribe(SubscriptionArn=s), *_SUB_GONE))
        filtered_sub = sub
    read_back = json.loads(sns.get_subscription_attributes(
        SubscriptionArn=filtered_sub)["Attributes"]["FilterPolicy"])
    assert read_back == policy, f"the filter policy reads back as {read_back!r}, not {policy!r}"

    t0 = time.monotonic()
    for label, (data_type, value) in _LEVELS.items():
        sns.publish(TopicArn=topic, Message=label,
                    MessageAttributes={"level": {"DataType": data_type, "StringValue": value}})

    control = _await_bodies(sqs, all_url, set(_LEVELS), 90)
    latency = time.monotonic() - t0
    assert sorted(control) == sorted(_LEVELS), (
        f"the unfiltered subscription must get every publish once, got {sorted(control)!r}")

    matched = _await_bodies(sqs, flt_url, _ADMITTED, 90)
    # Keep reading past three times the control's delivery time so a late non-match is caught.
    hold_s = max(10.0, 3 * latency)
    stop = time.monotonic() + hold_s
    while time.monotonic() < stop:
        matched.extend(_receive_bodies(sqs, flt_url))
    assert sorted(matched) == sorted(_ADMITTED), (
        f"level > 10 must admit exactly {sorted(_ADMITTED)} over a {hold_s:.0f}s hold, "
        f"got {sorted(matched)!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
