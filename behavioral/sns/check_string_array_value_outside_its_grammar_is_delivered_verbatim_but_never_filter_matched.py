"""string-array-value-outside-its-grammar-is-delivered-verbatim-but-never-filter-matched."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "string-array-value-outside-its-grammar-is-delivered-verbatim-but-never-filter-matched"
GROUP = "message-attributes"
SERVICES = ["sns"]

_TAG = "sns-string-array-grammar"
_POLICY = {"palette": ["amber"]}
# Values that name "amber" and that a policy on "palette" therefore matches.
_MATCHED = {
    "array": '["amber", 42, -0.5, true, false, null]',
    "json-string": '"amber"',
}
# Values that hold "amber" but are not an array of strings, numbers, booleans and null.
_UNMATCHED = {
    "bare-word": "amber",
    "json-object": '{"colour": "amber"}',
    "unclosed-array": '["amber", 42',
    "nested-array": '[["amber"]]',
    "array-of-objects": '[{"colour": "amber"}]',
}


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _queue_for(ctx, sqs, topic_arn: str) -> tuple[str, str]:
    """A queue that only this topic may send to; its deletion is registered."""
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-strarr-q-"),
                           tags={"sim2real": _TAG})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}}}],
    })})
    return url, arn


def _collect(sqs, url: str, into: dict[str, dict]) -> None:
    """One short receive; each message is deleted and kept by body."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1,
                              MessageAttributeNames=["All"]).get("Messages", [])
    for msg in got:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
        into[msg["Body"]] = msg


def _publish(sns, topic_arn: str, body: str, value: str) -> None:
    sns.publish(TopicArn=topic_arn, Message=body, MessageAttributes={
        "palette": {"DataType": "String.Array", "StringValue": value}})


@tags("axis:negative-delivery", "cap:c2", "concern:data-plane", "concern:eventing",
      "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """Publish accepts any String.Array value and hands it verbatim to an unfiltered subscriber, but
    a policy on the attribute matches only a JSON array of scalars or a JSON string naming the value.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/sns-message-attributes.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    topic_arn = sns.create_topic(Name=ctx.unique_name("sim2real-strarr-"),
                                 Tags=[{"Key": "sim2real", "Value": _TAG}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda t=topic_arn: sns.delete_topic(TopicArn=t), "NotFound"))

    plain_url, plain_arn = _queue_for(ctx, sqs, topic_arn)
    plain_sub = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=plain_arn,
                              Attributes={"RawMessageDelivery": "true"},
                              ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda s=plain_sub: sns.unsubscribe(SubscriptionArn=s), "NotFound"))
    filtered_url, filtered_arn = _queue_for(ctx, sqs, topic_arn)
    filtered_sub = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=filtered_arn,
                                 Attributes={"RawMessageDelivery": "true",
                                             "FilterPolicy": json.dumps(_POLICY)},
                                 ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda s=filtered_sub: sns.unsubscribe(SubscriptionArn=s), "NotFound"))

    left = ctx.time_left()
    budget = 240.0 if left is None else max(30.0, min(240.0, left - 90.0))
    deadline = time.monotonic() + budget
    plain: dict[str, dict] = {}
    filtered: dict[str, dict] = {}

    # A new filter policy takes effect eventually: settle until a round's non-matching probe is
    # withheld while its matching twin arrives.
    latency = None
    for attempt in range(10):
        grey, amber = f"probe-grey-{attempt}", f"probe-amber-{attempt}"
        _publish(sns, topic_arn, grey, '["grey"]')
        sent = time.monotonic()
        _publish(sns, topic_arn, amber, '["amber"]')
        while amber not in filtered:
            assert time.monotonic() < deadline, (
                f"the matching probe never reached the filtered queue; it holds {sorted(filtered)!r}")
            _collect(sqs, filtered_url, filtered)
        round_latency = time.monotonic() - sent
        hold_until = time.monotonic() + max(5.0, 2 * round_latency)
        while time.monotonic() < hold_until and grey not in filtered:
            _collect(sqs, filtered_url, filtered)
        if grey not in filtered:
            latency = round_latency
            break
    assert latency is not None, f"the filter policy never withheld a non-matching probe: {sorted(filtered)!r}"

    cases = {**_MATCHED, **_UNMATCHED}
    for label, value in cases.items():
        _publish(sns, topic_arn, f"case-{label}", value)

    want_plain = {f"case-{label}" for label in cases}
    want_filtered = {f"case-{label}" for label in _MATCHED}
    while not (want_plain <= set(plain) and want_filtered <= set(filtered)):
        assert time.monotonic() < deadline, (
            f"unfiltered queue lacks {sorted(want_plain - set(plain))!r}; "
            f"filtered queue lacks {sorted(want_filtered - set(filtered))!r}")
        _collect(sqs, plain_url, plain)
        _collect(sqs, filtered_url, filtered)

    for label, value in cases.items():
        attr = plain[f"case-{label}"].get("MessageAttributes", {}).get("palette", {})
        got = (attr.get("DataType"), attr.get("StringValue"))
        assert got == ("String.Array", value), (
            f"the {label} value reached the unfiltered queue as {got!r}, sent {value!r}")

    window_end = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < window_end:
        _collect(sqs, filtered_url, filtered)
    leaked = sorted(f"case-{label}" for label in _UNMATCHED if f"case-{label}" in filtered)
    assert leaked == [], f"the policy on 'palette' matched values outside the String.Array grammar: {leaked!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
