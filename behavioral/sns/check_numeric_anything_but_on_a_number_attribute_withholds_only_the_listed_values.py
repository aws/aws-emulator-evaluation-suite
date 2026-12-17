"""numeric-anything-but-on-a-number-attribute-withholds-only-the-listed-values."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "numeric-anything-but-on-a-number-attribute-withholds-only-the-listed-values"
GROUP = "message-filtering"
SERVICES = ["sns", "sqs"]

_QUEUE_GONE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")
_SUB_GONE = ("NotFound",)

# Number attribute value per publish label. 100 and 500 are listed; 1e2 is 100 spelled
# in exponent form, and 100.1 and 101 sit beside a listed value without equalling it.
_PRICES = {"p101": "101", "p100_1": "100.1", "p600": "600",
           "p100": "100", "p500": "500", "p1e2": "1e2"}
_ADMITTED = {"p101", "p100_1", "p600"}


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


def _queue_for_topic(ctx, sqs, topic_arn, label):
    """A queue whose policy lets only this topic send to it: (url, arn)."""
    url = sqs.create_queue(QueueName=ctx.unique_name(f"sim2real-sns-abnum-{label}-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), *_QUEUE_GONE))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    grant = {"Version": "2012-10-17", "Statement": [{
        "Sid": "TopicSends", "Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
        "Action": "sqs:SendMessage", "Resource": arn,
        "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}}}]}
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(grant)})
    return url, arn


def _drain(sqs, url):
    """Labels of every raw-delivered message one receive returns, deleting each."""
    resp = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
    labels = []
    for msg in resp.get("Messages", []):
        labels.append(msg["Body"])
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return labels


def _collect_until(sqs, url, wanted, budget_s):
    """Labels received until every one in ``wanted`` arrived; raises when the budget runs out."""
    seen = []
    deadline = time.monotonic() + budget_s
    while not wanted <= set(seen):
        if time.monotonic() > deadline:
            raise AssertionError(f"waited {budget_s}s; still missing {sorted(wanted - set(seen))}, "
                                 f"received {sorted(seen)}")
        seen.extend(_drain(sqs, url))
    return seen


@tags("axis:negative-delivery", "cap:c7", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A numeric anything-but list on a Number attribute admits every value unequal to a listed
    number and withholds the listed ones, including a listed number written in exponent form.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/numeric-value-matching.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    topic = sns.create_topic(Name=ctx.unique_name("sim2real-sns-abnum-"),
                             Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(lambda t=topic: sns.delete_topic(TopicArn=t))

    twin_url, twin_arn = _queue_for_topic(ctx, sqs, topic, "all")
    kept_url, kept_arn = _queue_for_topic(ctx, sqs, topic, "flt")
    policy = {"price": [{"anything-but": [100, 500]}]}
    subs = {}
    for label, arn, attrs in (
        ("twin", twin_arn, {"RawMessageDelivery": "true"}),
        ("filtered", kept_arn, {"RawMessageDelivery": "true", "FilterPolicy": json.dumps(policy)}),
    ):
        sub = sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=arn, Attributes=attrs,
                            ReturnSubscriptionArn=True)["SubscriptionArn"]
        ctx.on_cleanup(_teardown(lambda s=sub: sns.unsubscribe(SubscriptionArn=s), *_SUB_GONE))
        subs[label] = sub

    stored = json.loads(sns.get_subscription_attributes(
        SubscriptionArn=subs["filtered"])["Attributes"]["FilterPolicy"])
    assert stored == policy, f"the stored filter policy reads back as {stored!r}, not {policy!r}"

    started = time.monotonic()
    for label, price in _PRICES.items():
        sns.publish(TopicArn=topic, Message=label,
                    MessageAttributes={"price": {"DataType": "Number", "StringValue": price}})

    everything = _collect_until(sqs, twin_url, set(_PRICES), 90)
    latency = time.monotonic() - started
    assert sorted(everything) == sorted(_PRICES), (
        f"the unfiltered subscription must receive each publish once, got {sorted(everything)!r}")

    admitted = _collect_until(sqs, kept_url, _ADMITTED, 90)
    # Hold the queue past three times the twin's measured delivery time, so a late withheld
    # message is caught rather than missed by one read.
    window = max(10.0, 3 * latency)
    hold_until = time.monotonic() + window
    while time.monotonic() < hold_until:
        admitted.extend(_drain(sqs, kept_url))
    assert sorted(admitted) == sorted(_ADMITTED), (
        f"anything-but [100, 500] must admit exactly {sorted(_ADMITTED)} over a {window:.0f}s hold, "
        f"got {sorted(admitted)!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
