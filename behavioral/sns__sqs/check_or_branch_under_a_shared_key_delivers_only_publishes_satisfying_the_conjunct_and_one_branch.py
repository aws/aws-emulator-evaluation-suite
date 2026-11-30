"""or-branch-under-a-shared-key-delivers-only-publishes-satisfying-the-conjunct-and-one-branch."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "or-branch-under-a-shared-key-delivers-only-publishes-satisfying-the-conjunct-and-one-branch"
GROUP = "filter-policy"
SERVICES = ["sns", "sqs"]

_TAG = "or-under-conjunct"
_QUEUE_GONE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")

# label -> the String attributes it is published with.
_PUBLISHES = {
    "billing-gold": {"source": "billing", "tier": "gold"},
    "billing-eu": {"source": "billing", "zone": "eu-west"},
    "billing-both": {"source": "billing", "tier": "gold", "zone": "eu-north"},
    "billing-neither": {"source": "billing", "tier": "silver", "zone": "us-east"},
    "shipping-gold": {"source": "shipping", "tier": "gold", "zone": "eu-west"},
    "no-source": {"tier": "gold"},
}
_POLICY = {
    "source": ["billing"],
    "$or": [{"tier": ["gold"]}, {"zone": [{"prefix": "eu-"}]}],
}

def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()`` and re-raises everything except the not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _own_queue(ctx, sqs, topic_arn: str, prefix: str):
    """A queue whose policy admits SendMessage from this topic only; returns (url, arn)."""
    name = ctx.unique_name(prefix)
    url = sqs.create_queue(QueueName=name, tags={"sim2real": _TAG})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), *_QUEUE_GONE))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "sns.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}},
        }],
    }
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})
    return url, arn


def _labels_from(sqs, url: str) -> list:
    """Bodies received from ``url`` in one short poll, deleted once read."""
    msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2).get(
        "Messages", []
    )
    if msgs:
        sqs.delete_message_batch(
            QueueUrl=url,
            Entries=[{"Id": str(i), "ReceiptHandle": m["ReceiptHandle"]} for i, m in enumerate(msgs)],
        )
    return [m["Body"] for m in msgs]


def _gather(sqs, want: dict, budget_s: float = 150.0) -> dict:
    """Read every queue until each holds its wanted labels, then for max(10 s, 3L) more."""
    start = time.monotonic()
    seen = {url: [] for url in want}
    latency = None
    while True:
        for url in want:
            seen[url].extend(_labels_from(sqs, url))
        elapsed = time.monotonic() - start
        if latency is None and all(want[u] <= set(seen[u]) for u in want):
            latency = elapsed
        if latency is not None and elapsed >= latency + max(10.0, 3 * latency):
            return seen
        if latency is None and elapsed > budget_s:
            missing = {u.rsplit("/", 1)[-1]: sorted(want[u] - set(seen[u])) for u in want}
            raise AssertionError(f"expected deliveries never arrived within {budget_s}s: {missing!r}")


def _assert_drained(sqs, url: str, what: str, budget_s: float = 60.0) -> None:
    """The queue's own counters show no message left over beyond those received and deleted."""
    names = ["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"]
    deadline = time.monotonic() + budget_s
    delay = 1.0
    while True:
        attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=names)["Attributes"]
        counts = {n: int(attrs[n]) for n in names}
        if not any(counts.values()):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} queue still counts messages after its reads: {counts!r}")
        time.sleep(delay)
        delay = min(delay * 2, 8.0)


@tags("axis:negative-delivery", "cap:c1", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """`{source: [billing], $or: [{tier: [gold]}, {zone: [prefix eu-]}]}` is source AND (tier OR
    zone): a publish meeting both branches arrives, and one failing the conjunct or both
    branches is withheld while an unfiltered subscription on the same topic receives all six."""
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    topic_arn = sns.create_topic(
        Name=ctx.unique_name("sim2real-xsvc-orconj-"), Tags=[{"Key": "sim2real", "Value": _TAG}]
    )["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))

    filt_url, filt_arn = _own_queue(ctx, sqs, topic_arn, "sim2real-xsvc-orconj-filt-")
    all_url, all_arn = _own_queue(ctx, sqs, topic_arn, "sim2real-xsvc-orconj-all-")

    for queue_arn, attributes in (
        (filt_arn, {"RawMessageDelivery": "true", "FilterPolicy": json.dumps(_POLICY)}),
        (all_arn, {"RawMessageDelivery": "true"}),
    ):
        sub = sns.subscribe(
            TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn, ReturnSubscriptionArn=True,
            Attributes=attributes,
        )["SubscriptionArn"]
        ctx.on_cleanup(_teardown(lambda s=sub: sns.unsubscribe(SubscriptionArn=s), "NotFound"))

    for label, values in _PUBLISHES.items():
        attrs = {k: {"DataType": "String", "StringValue": v} for k, v in values.items()}
        sns.publish(TopicArn=topic_arn, Message=label, MessageAttributes=attrs)

    want_filt = {"billing-gold", "billing-eu", "billing-both"}
    seen = _gather(sqs, {filt_url: want_filt, all_url: set(_PUBLISHES)})
    _assert_drained(sqs, filt_url, "$or-under-conjunct")
    _assert_drained(sqs, all_url, "unfiltered")

    assert set(seen[all_url]) == set(_PUBLISHES), (
        f"unfiltered subscription received {sorted(set(seen[all_url]))!r}, "
        f"expected all of {sorted(_PUBLISHES)!r}"
    )
    assert set(seen[filt_url]) == want_filt, (
        f"$or-under-conjunct subscription received {sorted(set(seen[filt_url]))!r}, "
        f"expected exactly {sorted(want_filt)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
