"""message-body-or-of-two-numeric-ranges-on-one-key-delivers-only-values-outside-the-gap."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "message-body-or-of-two-numeric-ranges-on-one-key-delivers-only-values-outside-the-gap"
GROUP = "filtering"
SERVICES = ["sns", "sqs"]

_ABSENT_QUEUE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")
_UUID = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_POLICY = {"$or": [{"total": [{"numeric": [">", 100]}]}, {"total": [{"numeric": ["<", 0]}]}]}
# The body's JSON after the marker, written as sent -> whether either range admits it.
_CASES = {
    "above-upper": ('"total": 150', True),
    "below-lower": ('"total": -5', True),
    "exponent-above": ('"total": 1.5e2', True),
    "at-upper": ('"total": 100', False),
    "at-lower": ('"total": 0', False),
    "inside-gap": ('"total": 50', False),
    "key-missing": ('"amount": 150', False),
}


def _teardown(undo, *not_found: str):
    """Undo a create, letting through only the not-found codes given."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _new_queue(ctx, sqs, topic_arn: str, name: str) -> tuple[str, str]:
    """A tagged queue with a policy admitting this topic only; returns (url, arn)."""
    qname = ctx.unique_name(f"sim2real-xsvc-{name}-")
    url = sqs.create_queue(QueueName=qname, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), *_ABSENT_QUEUE))
    assert re.fullmatch(rf"https?://[^/]+/{ctx.account}/{re.escape(qname)}", url), (
        f"CreateQueue returned QueueUrl {url!r}, not a URL ending /{ctx.account}/{qname}")
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]
    assert re.fullmatch(
        rf"arn:[^:]+:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(qname)}", arn), (
        f"GetQueueAttributes returned QueueArn {arn!r} for queue {qname}")
    allow = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
        "Action": "sqs:SendMessage", "Resource": arn,
        "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}}}]}
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(allow)})
    return url, arn


def _join(ctx, sns, topic_arn: str, queue_arn: str, extra: dict) -> str:
    """A raw-delivery subscription of the queue, with ``extra`` attributes."""
    arn = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn,
                        Attributes={"RawMessageDelivery": "true", **extra},
                        ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: sns.unsubscribe(SubscriptionArn=a), "NotFound"))
    assert re.fullmatch(rf"{re.escape(topic_arn)}:{_UUID}", arn), (
        f"Subscribe returned SubscriptionArn {arn!r}, not the topic ARN plus a UUID")
    return arn


def _ids(sqs, url: str) -> set[str]:
    """Marker ids from one short receive; what was read is deleted."""
    msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                               WaitTimeSeconds=1).get("Messages", [])
    for m in msgs:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return {json.loads(m["Body"])["ref"] for m in msgs}


def _put(sns, topic_arn: str, ref: str, rest: str) -> None:
    """Publish ``{"ref": ref, <rest>}``, keeping the number's spelling exactly as written."""
    sns.publish(TopicArn=topic_arn, Message="{" + json.dumps("ref") + ": " + json.dumps(ref)
                + ", " + rest + "}")


def _ready(ctx, sns, sqs, topic_arn: str, url: str) -> None:
    """Publish an admitted total until the filtered queue holds it, so the policy is in force."""
    for attempt in range(8):
        probe = ctx.unique_name(f"rdy{attempt}-")
        _put(sns, topic_arn, probe, '"total": 999')
        stop = time.monotonic() + 15
        while time.monotonic() < stop:
            if probe in _ids(sqs, url):
                return
    raise AssertionError("the body-scoped numeric subscription never delivered an admitted total")


@tags("axis:negative-delivery", "cap:c7", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A MessageBody `$or` of `> 100` and `< 0` on one key delivers 150, 1.5e2 and -5 and
    withholds 100, 0, 50 and a body without the key: each branch keeps its own strict bound.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/and-or-logic.html
    Reference: https://docs.aws.amazon.com/sns/latest/dg/numeric-value-matching.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    topic_name = ctx.unique_name("sim2real-xsvc-orrange-")
    topic_arn = sns.create_topic(Name=topic_name,
                                 Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))
    assert re.fullmatch(
        rf"arn:[^:]+:sns:{re.escape(ctx.region)}:{ctx.account}:{re.escape(topic_name)}",
        topic_arn), f"CreateTopic returned TopicArn {topic_arn!r} for topic {topic_name}"

    ranged_url, ranged_arn = _new_queue(ctx, sqs, topic_arn, "rng")
    plain_url, plain_arn = _new_queue(ctx, sqs, topic_arn, "pln")
    sub = _join(ctx, sns, topic_arn, ranged_arn, {
        "FilterPolicy": json.dumps(_POLICY), "FilterPolicyScope": "MessageBody"})
    _join(ctx, sns, topic_arn, plain_arn, {})

    attrs = sns.get_subscription_attributes(SubscriptionArn=sub)["Attributes"]
    assert json.loads(attrs["FilterPolicy"]) == _POLICY, (
        f"the subscription holds {attrs['FilterPolicy']!r}, expected {_POLICY!r}")
    assert attrs["FilterPolicyScope"] == "MessageBody", (
        f"the subscription reports scope {attrs['FilterPolicyScope']!r}, expected 'MessageBody'")

    _ready(ctx, sns, sqs, topic_arn, ranged_url)

    refs = {ctx.unique_name("n-"): label for label in _CASES}
    should = {r for r, label in refs.items() if _CASES[label][1]}
    began = time.monotonic()
    for ref, label in refs.items():
        _put(sns, topic_arn, ref, _CASES[label][0])

    plain_seen: set[str] = set()
    ranged_seen: set[str] = set()
    while plain_seen != set(refs) or not should <= ranged_seen:
        if time.monotonic() - began > 120:
            raise AssertionError(
                f"after 120 s: unfiltered {len(plain_seen)}/{len(refs)}, filtered "
                f"{len(ranged_seen & should)}/{len(should)} of the admitted totals")
        plain_seen |= _ids(sqs, plain_url) & set(refs)
        ranged_seen |= _ids(sqs, ranged_url) & set(refs)
    elapsed = time.monotonic() - began

    # Read on for three unfiltered latencies so a withheld total that arrives late is caught.
    close = time.monotonic() + max(10.0, 3 * elapsed)
    while time.monotonic() < close:
        ranged_seen |= _ids(sqs, ranged_url) & set(refs)

    got = sorted(refs[r] for r in ranged_seen)
    want = sorted(label for label, (_, ok) in _CASES.items() if ok)
    assert got == want, f"the two-range $or delivered {got!r}; expected exactly {want!r}"
    assert plain_seen == set(refs), (
        f"the unfiltered subscription received {len(plain_seen)} of {len(refs)} bodies")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
