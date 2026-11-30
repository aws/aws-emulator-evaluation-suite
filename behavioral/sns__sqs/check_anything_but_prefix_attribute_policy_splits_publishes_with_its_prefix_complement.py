"""anything-but-prefix-attribute-policy-splits-publishes-with-its-prefix-complement."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "anything-but-prefix-attribute-policy-splits-publishes-with-its-prefix-complement"
GROUP = "filter-policy"
SERVICES = ["sns", "sqs"]

_TAG = "anything-but-prefix-split"
_QUEUE_GONE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")

# label -> the `event` attribute value it is published with (None: published without `event`).
_PUBLISHES = {
    "cancelled": "order-cancelled",
    "underscore": "order_number",
    "other-word": "data-entry",
    "upper-case": "Order-shipped",
    "bare-prefix": "order-",
    "no-event": None,
}
_EXCLUDING = {"event": [{"anything-but": {"prefix": "order-"}}]}
_INCLUDING = {"event": [{"prefix": "order-"}]}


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
    """An attribute policy `anything-but {prefix: "order-"}` withholds exactly the publishes whose
    `event` starts with `order-` (case-sensitive) and any publish lacking `event`; a twin `prefix`
    subscription receives exactly the `order-` publishes, and a publish lacking `event` reaches neither."""
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    topic_arn = sns.create_topic(
        Name=ctx.unique_name("sim2real-xsvc-abprefix-"), Tags=[{"Key": "sim2real", "Value": _TAG}]
    )["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))

    excl_url, excl_arn = _own_queue(ctx, sqs, topic_arn, "sim2real-xsvc-abprefix-excl-")
    incl_url, incl_arn = _own_queue(ctx, sqs, topic_arn, "sim2real-xsvc-abprefix-incl-")

    for queue_arn, policy in ((excl_arn, _EXCLUDING), (incl_arn, _INCLUDING)):
        sub = sns.subscribe(
            TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn, ReturnSubscriptionArn=True,
            Attributes={"RawMessageDelivery": "true", "FilterPolicy": json.dumps(policy)},
        )["SubscriptionArn"]
        ctx.on_cleanup(_teardown(lambda s=sub: sns.unsubscribe(SubscriptionArn=s), "NotFound"))

    for label, event in _PUBLISHES.items():
        attrs = {"channel": {"DataType": "String", "StringValue": "web"}}
        if event is not None:
            attrs["event"] = {"DataType": "String", "StringValue": event}
        sns.publish(TopicArn=topic_arn, Message=label, MessageAttributes=attrs)

    want_excl = {"underscore", "other-word", "upper-case"}
    want_incl = {"cancelled", "bare-prefix"}
    seen = _gather(sqs, {excl_url: want_excl, incl_url: want_incl})
    _assert_drained(sqs, excl_url, "anything-but prefix")
    _assert_drained(sqs, incl_url, "prefix twin")

    got_excl, got_incl = set(seen[excl_url]), set(seen[incl_url])
    assert got_excl == want_excl, (
        f"anything-but prefix 'order-' subscription received {sorted(got_excl)!r}, "
        f"expected exactly {sorted(want_excl)!r}"
    )
    assert got_incl == want_incl, (
        f"prefix 'order-' twin subscription received {sorted(got_incl)!r}, "
        f"expected exactly {sorted(want_incl)!r}"
    )
    assert "no-event" not in got_excl | got_incl, (
        f"a publish without the 'event' attribute reached a queue: excl={sorted(got_excl)!r} "
        f"incl={sorted(got_incl)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
