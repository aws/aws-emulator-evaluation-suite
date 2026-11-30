"""number-attribute-is-invisible-to-a-message-body-scoped-numeric-policy."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "number-attribute-is-invisible-to-a-message-body-scoped-numeric-policy"
GROUP = "filter-policy"
SERVICES = ["sns", "sqs"]

_TAG = "body-scope-number"
_QUEUE_GONE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")

# label -> (message body fields, Number `amount` attribute or None).
_PUBLISHES = {
    "body-only": ({"amount": 250}, None),
    "attribute-only": ({"amount": 5}, "250"),
    "both": ({"amount": 100}, "100"),
    "body-quoted": ({"amount": "250"}, None),
    "neither": ({"amount": 99.99999}, "99.99999"),
}
_POLICY = {"amount": [{"numeric": [">=", 100]}]}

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
    """The `label` of each JSON body received from ``url`` in one short poll, deleted once read."""
    msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2).get(
        "Messages", []
    )
    if msgs:
        sqs.delete_message_batch(
            QueueUrl=url,
            Entries=[{"Id": str(i), "ReceiptHandle": m["ReceiptHandle"]} for i, m in enumerate(msgs)],
        )
    return [json.loads(m["Body"])["label"] for m in msgs]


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
    """One numeric policy `amount >= 100` under scope MessageBody reads only the body's number,
    so a matching Number attribute does not deliver and a quoted body value does not match; the
    same policy under MessageAttributes on the same topic reads only the attribute."""
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    topic_arn = sns.create_topic(
        Name=ctx.unique_name("sim2real-xsvc-bodynum-"), Tags=[{"Key": "sim2real", "Value": _TAG}]
    )["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))

    body_url, body_arn = _own_queue(ctx, sqs, topic_arn, "sim2real-xsvc-bodynum-body-")
    attr_url, attr_arn = _own_queue(ctx, sqs, topic_arn, "sim2real-xsvc-bodynum-attr-")

    for queue_arn, scope in ((body_arn, "MessageBody"), (attr_arn, "MessageAttributes")):
        sub = sns.subscribe(
            TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn, ReturnSubscriptionArn=True,
            Attributes={"RawMessageDelivery": "true", "FilterPolicy": json.dumps(_POLICY),
                        "FilterPolicyScope": scope},
        )["SubscriptionArn"]
        ctx.on_cleanup(_teardown(lambda s=sub: sns.unsubscribe(SubscriptionArn=s), "NotFound"))

    for label, (fields, attribute) in _PUBLISHES.items():
        attrs = {"origin": {"DataType": "String", "StringValue": "ledger"}}
        if attribute is not None:
            attrs["amount"] = {"DataType": "Number", "StringValue": attribute}
        sns.publish(TopicArn=topic_arn, Message=json.dumps({"label": label, **fields}),
                    MessageAttributes=attrs)

    want_body = {"body-only", "both"}
    want_attr = {"attribute-only", "both"}
    seen = _gather(sqs, {body_url: want_body, attr_url: want_attr})
    _assert_drained(sqs, body_url, "MessageBody-scoped")
    _assert_drained(sqs, attr_url, "MessageAttributes-scoped")

    got_body = set(seen[body_url])
    got_attr = set(seen[attr_url])
    assert got_body == want_body, (
        f"MessageBody-scoped amount>=100 received {sorted(got_body)!r}, "
        f"expected exactly {sorted(want_body)!r}"
    )
    assert got_attr == want_attr, (
        f"MessageAttributes-scoped amount>=100 received {sorted(got_attr)!r}, "
        f"expected exactly {sorted(want_attr)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
