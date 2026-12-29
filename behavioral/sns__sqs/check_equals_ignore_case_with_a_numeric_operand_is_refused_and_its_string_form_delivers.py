"""equals-ignore-case-with-a-numeric-operand-is-refused-and-its-string-form-delivers."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "equals-ignore-case-with-a-numeric-operand-is-refused-and-its-string-form-delivers"
GROUP = "filtering"
SERVICES = ["sns", "sqs"]

_QUEUE_MISSING = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")
_UUID = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_REFUSED = {"tier": [{"equals-ignore-case": 7}]}
_LEGAL = {"tier": [{"equals-ignore-case": "7b"}]}
# (DataType, StringValue) -> whether the string-operand policy admits it.
_PUBLISHES = {
    ("String", "7b"): True,
    ("String", "7B"): True,
    ("String.Array", json.dumps(["x", "7B"])): True,
    ("String", "7"): False,
    ("String", "7bb"): False,
}


def _teardown(undo, *not_found: str):
    """Undo a create; only the listed not-found codes are tolerated."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises, naming its result."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call returned {result!r}")


def _make_queue(ctx, sqs, topic_arn: str, stem: str) -> tuple[str, str]:
    """A tagged queue granting SendMessage to this topic alone; returns (url, arn)."""
    qname = ctx.unique_name(f"sim2real-xsvc-{stem}-")
    url = sqs.create_queue(QueueName=qname, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), *_QUEUE_MISSING))
    assert re.fullmatch(rf"https?://[^/]+/{ctx.account}/{re.escape(qname)}", url), (
        f"CreateQueue returned QueueUrl {url!r}, not a URL ending /{ctx.account}/{qname}")
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]
    assert re.fullmatch(
        rf"arn:[^:]+:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(qname)}", arn), (
        f"GetQueueAttributes returned QueueArn {arn!r} for queue {qname}")
    doc = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
        "Action": "sqs:SendMessage", "Resource": arn,
        "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}}}]}
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(doc)})
    return url, arn


def _subscribe_kwargs(topic_arn: str, queue_arn: str, extra: dict) -> dict:
    return {"TopicArn": topic_arn, "Protocol": "sqs", "Endpoint": queue_arn,
            "Attributes": {"RawMessageDelivery": "true", **extra},
            "ReturnSubscriptionArn": True}


def _endpoints(sns, topic_arn: str) -> list[str]:
    """Every subscribed endpoint of the topic, across all pages."""
    pages = sns.get_paginator("list_subscriptions_by_topic").paginate(TopicArn=topic_arn)
    return [s["Endpoint"] for page in pages for s in page["Subscriptions"]]


def _read(sqs, url: str) -> set[str]:
    """Bodies from one short receive, each deleted once read."""
    msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                               WaitTimeSeconds=1).get("Messages", [])
    for m in msgs:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return {m["Body"] for m in msgs}


def _emit(sns, topic_arn: str, body: str, data_type: str, value: str) -> None:
    sns.publish(TopicArn=topic_arn, Message=body,
                MessageAttributes={"tier": {"DataType": data_type, "StringValue": value}})


def _await_filter(ctx, sns, sqs, topic_arn: str, url: str) -> None:
    """Send a matching value until the filtered queue receives it, so the filter is in force."""
    for attempt in range(8):
        probe = ctx.unique_name(f"ready{attempt}-")
        _emit(sns, topic_arn, probe, "String", "7B")
        stop = time.monotonic() + 15
        while time.monotonic() < stop:
            if probe in _read(sqs, url):
                return
    raise AssertionError("the string-operand subscription never delivered a matching value")


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Subscribe refuses `{"equals-ignore-case": 7}` with InvalidParameter and adds no subscription;
    the string operand "7b" is accepted and delivers 7b, 7B and an array holding 7B, not 7 or 7bb.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/string-value-matching.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    topic_name = ctx.unique_name("sim2real-xsvc-eicn-")
    topic_arn = sns.create_topic(Name=topic_name,
                                 Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))
    assert re.fullmatch(
        rf"arn:[^:]+:sns:{re.escape(ctx.region)}:{ctx.account}:{re.escape(topic_name)}",
        topic_arn), f"CreateTopic returned TopicArn {topic_arn!r} for topic {topic_name}"

    picky_url, picky_arn = _make_queue(ctx, sqs, topic_arn, "eic")
    open_url, open_arn = _make_queue(ctx, sqs, topic_arn, "open")

    source = json.dumps(_REFUSED, separators=(",", ":"))
    code, message = _refusal(lambda: sns.subscribe(
        **_subscribe_kwargs(topic_arn, picky_arn, {"FilterPolicy": source})))
    # The parser reports the column just past the offending operand.
    column = source.index(":7}") + 3
    expected = ("Invalid parameter: Attributes Reason: FilterPolicy: equals-ignore-case match "
                f"pattern must be a string\n at [Source: (String)\"{source}\"; line: 1, "
                f"column: {column}]")
    assert (code, message) == ("InvalidParameter", expected), (
        f"a numeric equals-ignore-case operand was answered {code!r}: {message!r}")
    listed = _endpoints(sns, topic_arn)
    assert picky_arn not in listed, (
        f"the refused Subscribe still left a subscription for the queue: {len(listed)} listed")

    sub = sns.subscribe(**_subscribe_kwargs(
        topic_arn, picky_arn, {"FilterPolicy": json.dumps(_LEGAL)}))["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=sub), "NotFound"))
    every = sns.subscribe(**_subscribe_kwargs(topic_arn, open_arn, {}))["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=every), "NotFound"))
    for label, sub_arn in (("filtered", sub), ("unfiltered", every)):
        assert re.fullmatch(rf"{re.escape(topic_arn)}:{_UUID}", sub_arn), (
            f"Subscribe returned {label} SubscriptionArn {sub_arn!r}, not the topic ARN "
            "plus a UUID")

    held = json.loads(sns.get_subscription_attributes(
        SubscriptionArn=sub)["Attributes"]["FilterPolicy"])
    assert held == _LEGAL, f"the accepted subscription holds {held!r}, expected {_LEGAL!r}"

    _await_filter(ctx, sns, sqs, topic_arn, picky_url)

    tagged = {ctx.unique_name("e-"): pub for pub in _PUBLISHES}
    wanted = {m for m, pub in tagged.items() if _PUBLISHES[pub]}
    t0 = time.monotonic()
    for marker, (data_type, value) in tagged.items():
        _emit(sns, topic_arn, marker, data_type, value)

    seen_open: set[str] = set()
    seen_picky: set[str] = set()
    while seen_open != set(tagged) or not wanted <= seen_picky:
        if time.monotonic() - t0 > 120:
            raise AssertionError(
                f"after 120 s: unfiltered {len(seen_open)}/{len(tagged)}, filtered "
                f"{len(seen_picky & wanted)}/{len(wanted)} of the matching publishes")
        seen_open |= _read(sqs, open_url) & set(tagged)
        seen_picky |= _read(sqs, picky_url) & set(tagged)
    lag = time.monotonic() - t0

    # Watch the filtered queue for three unfiltered latencies so a late mismatch shows up.
    until = time.monotonic() + max(10.0, 3 * lag)
    while time.monotonic() < until:
        seen_picky |= _read(sqs, picky_url) & set(tagged)

    got = sorted(tagged[m] for m in seen_picky)
    want = sorted(pub for pub, ok in _PUBLISHES.items() if ok)
    assert got == want, f"equals-ignore-case \"7b\" delivered {got!r}; expected exactly {want!r}"
    assert seen_open == set(tagged), (
        f"the unfiltered subscription received {len(seen_open)} of {len(tagged)} publishes")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
