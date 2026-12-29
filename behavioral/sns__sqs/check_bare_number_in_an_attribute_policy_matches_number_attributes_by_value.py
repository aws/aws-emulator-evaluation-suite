"""bare-number-in-an-attribute-policy-matches-number-attributes-by-value."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bare-number-in-an-attribute-policy-matches-number-attributes-by-value"
GROUP = "filtering"
SERVICES = ["sns", "sqs"]

_MISSING_QUEUE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")
_UUID = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_POLICY = {"qty": [100]}
# (DataType, StringValue) -> whether the policy admits it.
_PUBLISHES = {
    ("Number", "100"): True,
    ("Number", "1e2"): True,
    ("Number", "100.0"): True,
    ("Number", "101"): False,
    ("String", "100"): False,
}


def _teardown(undo, *not_found: str):
    """Undo a create; the resource's own not-found codes pass, any other error raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _queue(ctx, sqs, topic_arn: str, part: str) -> tuple[str, str]:
    """A tagged queue receiving from this topic alone; returns (url, arn)."""
    qname = ctx.unique_name(f"sim2real-xsvc-{part}-")
    url = sqs.create_queue(QueueName=qname, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), *_MISSING_QUEUE))
    assert re.fullmatch(rf"https?://[^/]+/{ctx.account}/{re.escape(qname)}", url), (
        f"CreateQueue returned QueueUrl {url!r}, not a URL ending /{ctx.account}/{qname}")
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]
    assert re.fullmatch(
        rf"arn:[^:]+:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(qname)}", arn), (
        f"GetQueueAttributes returned QueueArn {arn!r} for queue {qname}")
    rule = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
        "Action": "sqs:SendMessage", "Resource": arn,
        "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}}}]}
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(rule)})
    return url, arn


def _hook(ctx, sns, topic_arn: str, queue_arn: str, extra: dict) -> str:
    """Raw-delivery subscription of the queue; returns its ARN."""
    arn = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn,
                        Attributes={"RawMessageDelivery": "true", **extra},
                        ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: sns.unsubscribe(SubscriptionArn=a), "NotFound"))
    assert re.fullmatch(rf"{re.escape(topic_arn)}:{_UUID}", arn), (
        f"Subscribe returned SubscriptionArn {arn!r}, not the topic ARN plus a UUID")
    return arn


def _collect(sqs, url: str) -> set[str]:
    """Bodies of one short receive, each deleted after it is read."""
    msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                               WaitTimeSeconds=1).get("Messages", [])
    for m in msgs:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return {m["Body"] for m in msgs}


def _publish(sns, topic_arn: str, body: str, data_type: str, value: str) -> None:
    sns.publish(TopicArn=topic_arn, Message=body,
                MessageAttributes={"qty": {"DataType": data_type, "StringValue": value}})


def _armed(ctx, sns, sqs, topic_arn: str, url: str) -> None:
    """Publish Number 100 until the filtered queue holds it, so the policy is in force."""
    for attempt in range(8):
        probe = ctx.unique_name(f"arm{attempt}-")
        _publish(sns, topic_arn, probe, "Number", "100")
        stop = time.monotonic() + 15
        while time.monotonic() < stop:
            if probe in _collect(sqs, url):
                return
    raise AssertionError("the numeric-literal subscription never delivered Number 100")


@tags("axis:negative-delivery", "cap:c7", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """`{"qty": [100]}` delivers Number attributes written 100, 1e2 and 100.0 and withholds
    Number 101 and String "100": an unquoted policy value matches Number attributes by value.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/numeric-value-matching.html
    Reference: https://docs.aws.amazon.com/sns/latest/dg/subscription-filter-policy-constraints.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    topic_name = ctx.unique_name("sim2real-xsvc-barenum-")
    topic_arn = sns.create_topic(Name=topic_name,
                                 Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))
    assert re.fullmatch(
        rf"arn:[^:]+:sns:{re.escape(ctx.region)}:{ctx.account}:{re.escape(topic_name)}",
        topic_arn), f"CreateTopic returned TopicArn {topic_arn!r} for topic {topic_name}"

    num_url, num_arn = _queue(ctx, sqs, topic_arn, "num")
    any_url, any_arn = _queue(ctx, sqs, topic_arn, "any")
    sub = _hook(ctx, sns, topic_arn, num_arn, {"FilterPolicy": json.dumps(_POLICY)})
    _hook(ctx, sns, topic_arn, any_arn, {})

    kept = json.loads(sns.get_subscription_attributes(
        SubscriptionArn=sub)["Attributes"]["FilterPolicy"])
    assert kept == _POLICY, f"the subscription holds FilterPolicy {kept!r}, expected {_POLICY!r}"

    _armed(ctx, sns, sqs, topic_arn, num_url)

    sent = {ctx.unique_name("q-"): pub for pub in _PUBLISHES}
    match = {m for m, pub in sent.items() if _PUBLISHES[pub]}
    t0 = time.monotonic()
    for marker, (data_type, value) in sent.items():
        _publish(sns, topic_arn, marker, data_type, value)

    any_seen: set[str] = set()
    num_seen: set[str] = set()
    while any_seen != set(sent) or not match <= num_seen:
        if time.monotonic() - t0 > 120:
            raise AssertionError(
                f"after 120 s: unfiltered {len(any_seen)}/{len(sent)}, filtered "
                f"{sorted(sent[m] for m in num_seen)!r} of {sorted(sent[m] for m in match)!r}")
        any_seen |= _collect(sqs, any_url) & set(sent)
        num_seen |= _collect(sqs, num_url) & set(sent)
    lag = time.monotonic() - t0

    # Go on reading for three unfiltered latencies so a late non-match is not missed.
    stop = time.monotonic() + max(10.0, 3 * lag)
    while time.monotonic() < stop:
        num_seen |= _collect(sqs, num_url) & set(sent)

    got = sorted(sent[m] for m in num_seen)
    want = sorted(pub for pub, ok in _PUBLISHES.items() if ok)
    assert got == want, f"the numeric literal 100 delivered {got!r}; expected exactly {want!r}"
    assert any_seen == set(sent), (
        f"the unfiltered subscription received {len(any_seen)} of {len(sent)} publishes")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
