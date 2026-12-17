"""anything-but-suffix-with-a-numeric-operand-is-refused-and-the-stored-policy-keeps-filtering."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "anything-but-suffix-with-a-numeric-operand-is-refused-and-the-stored-policy-keeps-filtering"
GROUP = "filter-policy"
SERVICES = ["sns", "sqs"]

# The legal neighbour quotes the operand; the refused policy differs only by an unquoted number.
_STRING_OPERAND = {"code": [{"anything-but": {"suffix": "7"}}]}
_NUMBER_OPERAND = {"code": [{"anything-but": {"suffix": 7}}]}
# label -> (value of the `code` String attribute; must the stored policy deliver it)
_CASES = {"ends-in-7": ("x-17", False), "ends-in-8": ("x-18", True), "seven": ("7", False)}
_QUEUE_GONE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it returned {result!r}")


def _topic_queue(ctx, sqs, topic_arn: str, stem: str) -> tuple[str, str]:
    """A tagged queue that accepts SendMessage from ``topic_arn`` alone; returns (url, arn)."""
    url = sqs.create_queue(QueueName=ctx.unique_name(stem), tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), *_QUEUE_GONE))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
        "Action": "sqs:SendMessage", "Resource": arn,
        "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}}}]}
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(grant)})
    return url, arn


def _attach(ctx, sns, topic_arn: str, queue_arn: str, attributes: dict) -> str:
    sub = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn,
                        Attributes=attributes, ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda s=sub: sns.unsubscribe(SubscriptionArn=s), "NotFound"))
    return sub


def _publish(sns, topic_arn: str, label: str, code: str) -> None:
    sns.publish(TopicArn=topic_arn, Message=label, MessageAttributes={
        "label": {"DataType": "String", "StringValue": label},
        "code": {"DataType": "String", "StringValue": code}})


def _drain(sqs, url: str) -> list[str]:
    """Bodies of one short receive; each received message is deleted."""
    msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                               WaitTimeSeconds=1).get("Messages", [])
    if msgs:
        sqs.delete_message_batch(QueueUrl=url, Entries=[
            {"Id": str(i), "ReceiptHandle": m["ReceiptHandle"]} for i, m in enumerate(msgs)])
    return [m["Body"] for m in msgs]


def _until_live(sns, sqs, topic_arn: str, url: str) -> None:
    """Publish a value the filter admits until the filtered queue receives one."""
    for attempt in range(8):
        _publish(sns, topic_arn, f"warm-{attempt}", "x-10")
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            if any(b.startswith("warm-") for b in _drain(sqs, url)):
                return
    raise AssertionError("the filtered subscription never delivered an admitted warm-up publish")


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """SetSubscriptionAttributes refuses `anything-but {suffix: 7}`, whose operand is not a string,
    and the subscription keeps its stored `anything-but {suffix: "7"}` policy, which still
    withholds values ending in 7 and delivers the rest.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/string-value-matching.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    topic_arn = sns.create_topic(Name=ctx.unique_name("sim2real-xsvc-abn-"),
                                 Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))

    filtered_url, filtered_arn = _topic_queue(ctx, sqs, topic_arn, "sim2real-xsvc-abn-f-")
    every_url, every_arn = _topic_queue(ctx, sqs, topic_arn, "sim2real-xsvc-abn-a-")
    sub = _attach(ctx, sns, topic_arn, filtered_arn, {
        "RawMessageDelivery": "true", "FilterPolicy": json.dumps(_STRING_OPERAND)})
    _attach(ctx, sns, topic_arn, every_arn, {"RawMessageDelivery": "true"})
    _until_live(sns, sqs, topic_arn, filtered_url)

    refused = json.dumps(_NUMBER_OPERAND, separators=(",", ":"))
    got = _refusal(lambda: sns.set_subscription_attributes(
        SubscriptionArn=sub, AttributeName="FilterPolicy", AttributeValue=refused))
    # The parser's 1-based column points just past the unquoted operand.
    column = refused.index(":7}") + 3
    want_msg = ("Invalid parameter: FilterPolicy: prefix/suffix match pattern must be a string\n"
                f' at [Source: (String)"{refused}"; line: 1, column: {column}]')
    assert got == ("InvalidParameter", want_msg), f"a numeric suffix operand was answered {got!r}"

    stored = sns.get_subscription_attributes(SubscriptionArn=sub)["Attributes"]
    assert json.loads(stored["FilterPolicy"]) == _STRING_OPERAND, (
        f"after the refusal the subscription holds FilterPolicy {stored['FilterPolicy']!r}")

    start = time.monotonic()
    for label, (code, _) in _CASES.items():
        _publish(sns, topic_arn, label, code)

    every: set[str] = set()
    filtered: set[str] = set()
    deadline = start + 120
    while every < set(_CASES):
        assert time.monotonic() < deadline, (
            f"the unfiltered queue received only {sorted(every)!r} of {sorted(_CASES)!r}")
        every.update(b for b in _drain(sqs, every_url) if not b.startswith("warm-"))
        filtered.update(b for b in _drain(sqs, filtered_url) if not b.startswith("warm-"))
    latency = time.monotonic() - start

    # Withheld publishes are proven absent over a window derived from the control's latency.
    hold_until = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < hold_until:
        filtered.update(b for b in _drain(sqs, filtered_url) if not b.startswith("warm-"))

    want = {label for label, (_, delivered) in _CASES.items() if delivered}
    assert every == set(_CASES), f"the unfiltered queue received {sorted(every)!r}"
    assert filtered == want, (
        f"the stored policy delivered {sorted(filtered)!r}; expected exactly {sorted(want)!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
