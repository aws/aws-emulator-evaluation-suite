"""attribute-equals-ignore-case-filter-matches-any-casing-but-not-a-longer-value."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "attribute-equals-ignore-case-filter-matches-any-casing-but-not-a-longer-value"
GROUP = "filter-policy"
SERVICES = ["sns", "sqs"]

_POLICY = {"tier": [{"equals-ignore-case": "Gold"}]}
# (DataType, StringValue) of the `tier` attribute -> whether the filter must deliver it
_SENDS = {
    ("String", "gold"): True,
    ("String", "GOLD"): True,
    ("String", "gOlD"): True,
    ("String.Array", '["silver", "GOLD"]'): True,
    ("String", "golden"): False,
    ("String", "gold "): False,
    ("String.Array", '["silver", "bronze"]'): False,
}


def _teardown(undo, *not_found: str):
    """Wrap a delete so that it raises on every error except the resource's own not-found codes."""

    def wrapped() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return wrapped


def _queue(ctx, sqs, which: str, topic_arn: str) -> tuple[str, str]:
    url = sqs.create_queue(QueueName=ctx.unique_name(f"sim2real-xsvc-eic-{which}-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist"))
    arn = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    allow = {
        "Effect": "Allow",
        "Principal": {"Service": "sns.amazonaws.com"},
        "Action": "sqs:SendMessage",
        "Resource": arn,
        "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}},
    }
    sqs.set_queue_attributes(QueueUrl=url, Attributes={
        "Policy": json.dumps({"Version": "2012-10-17", "Statement": [allow]})})
    return url, arn


def _subscribe_queue(ctx, sns, topic_arn: str, queue_arn: str, attributes: dict) -> str:
    sub = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn,
                        Attributes={"RawMessageDelivery": "true", **attributes},
                        ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda s=sub: sns.unsubscribe(SubscriptionArn=s), "NotFound"))
    return sub


def _emit(sns, topic_arn: str, marker: str, data_type: str, value: str) -> None:
    sns.publish(TopicArn=topic_arn, Message=marker,
                MessageAttributes={"tier": {"DataType": data_type, "StringValue": value}})


def _pull(sqs, url: str) -> set[str]:
    """Receive with a short long poll, delete the batch and return its bodies."""
    msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2).get(
        "Messages", [])
    if msgs:
        sqs.delete_message_batch(QueueUrl=url, Entries=[
            {"Id": str(j), "ReceiptHandle": m["ReceiptHandle"]} for j, m in enumerate(msgs)])
    return {m["Body"] for m in msgs}


def _wait_live(sns, sqs, topic_arn: str, url: str, marker: str) -> None:
    """Emit a matching warm-up until the filtered queue receives it."""
    for _ in range(5):
        _emit(sns, topic_arn, marker, "String", "GoLd")
        end = time.monotonic() + 20
        while time.monotonic() < end:
            if marker in _pull(sqs, url):
                return
    raise AssertionError("the filtered queue never received the matching warm-up message")


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """`{"equals-ignore-case": "Gold"}` delivers gold, GOLD, gOlD and an array holding GOLD, and
    withholds golden, a trailing space and an array without it: case folds, length does not.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/string-value-matching.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    topic_arn = sns.create_topic(Name=ctx.unique_name("sim2real-xsvc-eic-"),
                                 Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))

    filtered_url, filtered_arn = _queue(ctx, sqs, "f", topic_arn)
    control_url, control_arn = _queue(ctx, sqs, "c", topic_arn)
    sub = _subscribe_queue(ctx, sns, topic_arn, filtered_arn, {"FilterPolicy": json.dumps(_POLICY)})
    _subscribe_queue(ctx, sns, topic_arn, control_arn, {})

    echoed = json.loads(sns.get_subscription_attributes(
        SubscriptionArn=sub)["Attributes"]["FilterPolicy"])
    assert echoed == _POLICY, f"GetSubscriptionAttributes returned {echoed!r}, expected {_POLICY!r}"

    _wait_live(sns, sqs, topic_arn, filtered_url, ctx.unique_name("warm-"))

    case_of = {ctx.unique_name("t-"): send for send in _SENDS}
    should = {m for m, send in case_of.items() if _SENDS[send]}
    started = time.monotonic()
    for marker, (data_type, value) in case_of.items():
        _emit(sns, topic_arn, marker, data_type, value)

    seen_control: set[str] = set()
    seen_filtered: set[str] = set()
    while seen_control != set(case_of) or not should <= seen_filtered:
        if time.monotonic() - started > 120:
            raise AssertionError(
                f"after 120 s: control {len(seen_control)}/{len(case_of)}, filtered "
                f"{len(seen_filtered & should)}/{len(should)} of the matching messages")
        seen_control |= _pull(sqs, control_url) & set(case_of)
        seen_filtered |= _pull(sqs, filtered_url) & set(case_of)
    lag = time.monotonic() - started

    # Go on reading for three control latencies so that a late non-match is not missed.
    stop_at = time.monotonic() + max(10.0, 3 * lag)
    while time.monotonic() < stop_at:
        seen_filtered |= _pull(sqs, filtered_url) & set(case_of)

    got = sorted(case_of[m] for m in seen_filtered)
    want = sorted(send for send, ok in _SENDS.items() if ok)
    assert got == want, f"equals-ignore-case delivered {got!r}; expected exactly {want!r}"
    assert seen_control == set(case_of), (
        f"the unfiltered subscription received {len(seen_control)} of {len(case_of)} messages")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
