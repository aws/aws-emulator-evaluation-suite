"""attribute-filter-matches-a-quoted-value-only-when-the-publisher-escapes-the-quote."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "attribute-filter-matches-a-quoted-value-only-when-the-publisher-escapes-the-quote"
GROUP = "filter-policy"
SERVICES = ["sns"]

# The attribute value the filter names, holding two double quotes.
_PLAIN = 'say "hi"'
# The same value with each quote escaped by a backslash, as the publisher must send it.
_ESCAPED = 'say \\"hi\\"'
# A plain value both filters list too, used to prove each filtered subscription is live.
_MARKER_VALUE = "live-marker"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _queue(ctx, sqs, topic_arn: str, label: str) -> tuple[str, str]:
    """A queue of this check that only ``topic_arn`` may send to; returns (url, arn)."""
    url = sqs.create_queue(
        QueueName=ctx.unique_name(f"sim2real-quote-{label}-"),
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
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


def _subscribe(ctx, sns, topic_arn: str, queue_arn: str, policy_text: str | None) -> str:
    attrs = {"RawMessageDelivery": "true"}
    if policy_text is not None:
        attrs["FilterPolicy"] = policy_text
    sub = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn,
                        Attributes=attrs, ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda s=sub: sns.unsubscribe(SubscriptionArn=s), "NotFound"))
    assert re.fullmatch(rf"{re.escape(topic_arn)}:[0-9a-f-]{{36}}", sub), (
        f"an SQS subscription ARN must be the topic ARN plus a UUID, got shape {sub.split(':')[:5]!r}"
    )
    return sub


def _drain(sqs, url: str) -> set[str]:
    """Bodies received in one short long-poll, each deleted once read."""
    got = set()
    for m in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1).get("Messages", []):
        got.add(m["Body"])
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return got


def _budget(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(10.0, min(cap, left - 60.0))


def _publish(sns, topic_arn: str, body: str, value: str) -> None:
    sns.publish(TopicArn=topic_arn, Message=body,
                MessageAttributes={"label": {"DataType": "String", "StringValue": value}})


def _make_live(ctx, sns, sqs, topic_arn: str, urls: dict[str, str]) -> None:
    """Publish a plainly matching marker until every filtered subscription has delivered one."""
    pending = dict(urls)
    for _ in range(8):
        marker = ctx.unique_name("marker-")
        _publish(sns, topic_arn, marker, _MARKER_VALUE)
        deadline = time.monotonic() + 20
        while pending and time.monotonic() < deadline:
            for name, url in sorted(pending.items()):
                if any(b.startswith("marker-") for b in _drain(sqs, url)):
                    del pending[name]
        if not pending:
            return
    raise AssertionError(f"filtered subscriptions {sorted(pending)!r} never delivered a matching marker")


@tags("axis:negative-delivery", "cap:c7", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """An attribute filter listing a value with double quotes matches only a published value whose
    quotes are backslash-escaped; the raw value is withheld, and so is a policy escaping it twice.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/subscription-filter-policy-constraints.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    topic_arn = sns.create_topic(Name=ctx.unique_name("sim2real-quote-topic-"),
                                 Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))
    assert re.fullmatch(rf"arn:[^:]+:sns:{re.escape(ctx.region)}:{ctx.account}:sim2real-quote-topic-.+",
                        topic_arn), f"CreateTopic returned an ARN of an unexpected shape: {topic_arn.split(':')[:5]!r}"

    control_url, control_arn = _queue(ctx, sqs, topic_arn, "all")
    single_url, single_arn = _queue(ctx, sqs, topic_arn, "single")
    double_url, double_arn = _queue(ctx, sqs, topic_arn, "double")

    # The policy text JSON-encodes the value once; the second policy escapes its quotes again first.
    single_policy = json.dumps({"label": [_PLAIN, _MARKER_VALUE]})
    double_policy = json.dumps({"label": [_ESCAPED, _MARKER_VALUE]})
    _subscribe(ctx, sns, topic_arn, control_arn, None)
    single_sub = _subscribe(ctx, sns, topic_arn, single_arn, single_policy)
    double_sub = _subscribe(ctx, sns, topic_arn, double_arn, double_policy)

    for sub, text in ((single_sub, single_policy), (double_sub, double_policy)):
        stored = sns.get_subscription_attributes(SubscriptionArn=sub)["Attributes"].get("FilterPolicy")
        assert stored is not None and json.loads(stored) == json.loads(text), (
            f"the subscription stored FilterPolicy {stored!r}, expected the policy {text!r}"
        )

    _make_live(ctx, sns, sqs, topic_arn, {"single": single_url, "double": double_url})

    raw_body = ctx.unique_name("raw-quote-")
    escaped_body = ctx.unique_name("escaped-quote-")
    _publish(sns, topic_arn, raw_body, _PLAIN)
    _publish(sns, topic_arn, escaped_body, _ESCAPED)

    # Both publishes reach the unfiltered subscription: the topic accepted each one.
    budget = _budget(ctx, 120.0)
    start = time.monotonic()
    control_seen: set[str] = set()
    single_seen: set[str] = set()
    double_seen: set[str] = set()
    while not ({raw_body, escaped_body} <= control_seen and escaped_body in single_seen):
        if time.monotonic() - start > budget:
            raise AssertionError(
                f"after {budget:.0f}s the unfiltered queue had {sorted(control_seen)!r} and the "
                f"once-encoded filter had {sorted(single_seen)!r}; both expected the escaped publish"
            )
        control_seen |= _drain(sqs, control_url)
        single_seen |= _drain(sqs, single_url)
        double_seen |= _drain(sqs, double_url)
    latency = time.monotonic() - start

    window = max(10.0, 3.0 * latency)
    deadline = time.monotonic() + window
    while time.monotonic() < deadline:
        single_seen |= _drain(sqs, single_url)
        double_seen |= _drain(sqs, double_url)

    assert raw_body not in single_seen, (
        f"the filter listing {_PLAIN!r} delivered the publish whose value carried unescaped quotes; "
        f"it received {sorted(single_seen)!r}"
    )
    # A late duplicate of a live marker is legal; only the two quoted publishes are graded here.
    quoted_in_double = double_seen & {raw_body, escaped_body}
    assert quoted_in_double == set(), (
        f"the filter escaping the quotes twice delivered {sorted(quoted_in_double)!r} within "
        f"{window:.0f}s; it matches neither publish"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
