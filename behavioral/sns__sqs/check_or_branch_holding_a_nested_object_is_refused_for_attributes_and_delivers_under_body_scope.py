"""or-branch-holding-a-nested-object-is-refused-for-attributes-and-delivers-under-body-scope."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "or-branch-holding-a-nested-object-is-refused-for-attributes-and-delivers-under-body-scope"
GROUP = "filtering"
SERVICES = ["sns", "sqs"]

_NO_QUEUE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")
_UUID = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_NESTED_REFUSAL = ("Invalid parameter: Attributes Reason: Filter policy scope MessageAttributes "
                   "does not support nested filter policy")
# One flat branch and one branch that descends into an object.
_POLICY = {"kind": ["order"], "$or": [{"tier": ["gold"]}, {"ship": {"mode": ["rush"]}}]}
# Body fields (besides the marker) -> whether the body-scoped policy admits them.
_BODIES = {
    "flat-branch": ({"kind": "order", "tier": "gold"}, True),
    "nested-branch": ({"kind": "order", "ship": {"mode": "rush"}}, True),
    "nested-miss": ({"kind": "order", "ship": {"mode": "slow"}}, False),
    "nested-key-flattened": ({"kind": "order", "mode": "rush"}, False),
    "conjunct-miss": ({"kind": "refund", "tier": "gold"}, False),
}


def _teardown(undo, *not_found: str):
    """A cleanup that tolerates only the given not-found codes and raises on anything else."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an accepted call raises with its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _queue_for(ctx, sqs, topic_arn: str, label: str) -> tuple[str, str]:
    """A tagged queue only ``topic_arn`` may send to; returns (url, arn)."""
    qname = ctx.unique_name(f"sim2real-xsvc-{label}-")
    url = sqs.create_queue(QueueName=qname, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), *_NO_QUEUE))
    assert re.fullmatch(rf"https?://[^/]+/{ctx.account}/{re.escape(qname)}", url), (
        f"CreateQueue returned QueueUrl {url!r}, not a URL ending /{ctx.account}/{qname}")
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]
    assert re.fullmatch(
        rf"arn:[^:]+:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(qname)}", arn), (
        f"GetQueueAttributes returned QueueArn {arn!r} for queue {qname}")
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
        "Action": "sqs:SendMessage", "Resource": arn,
        "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}}}]}
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})
    return url, arn


def _sub_args(topic_arn: str, queue_arn: str, extra: dict) -> dict:
    return {"TopicArn": topic_arn, "Protocol": "sqs", "Endpoint": queue_arn,
            "Attributes": {"RawMessageDelivery": "true", **extra},
            "ReturnSubscriptionArn": True}


def _listed_endpoints(sns, topic_arn: str) -> list[str]:
    pages = sns.get_paginator("list_subscriptions_by_topic").paginate(TopicArn=topic_arn)
    return [s["Endpoint"] for page in pages for s in page["Subscriptions"]]


def _markers(sqs, url: str) -> set[str]:
    """The `id` field of each body from one short receive; every message read is deleted."""
    msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                               WaitTimeSeconds=1).get("Messages", [])
    for m in msgs:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return {json.loads(m["Body"])["id"] for m in msgs}


def _post(sns, topic_arn: str, marker: str, fields: dict) -> None:
    sns.publish(TopicArn=topic_arn, Message=json.dumps({"id": marker, **fields}))


def _filter_live(ctx, sns, sqs, topic_arn: str, url: str) -> None:
    """Publish an admitted body until the filtered queue has it, so the filter is in force."""
    for attempt in range(8):
        probe = ctx.unique_name(f"go{attempt}-")
        _post(sns, topic_arn, probe, {"kind": "order", "tier": "gold"})
        stop = time.monotonic() + 15
        while time.monotonic() < stop:
            if probe in _markers(sqs, url):
                return
    raise AssertionError("the body-scoped subscription never delivered an admitted body")


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Subscribe refuses an attribute-scoped policy whose `$or` branch nests an object, with
    InvalidParameter and no subscription; under MessageBody scope the same policy delivers a body
    meeting `kind` and either branch, and withholds the rest.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/and-or-logic.html
    Reference: https://docs.aws.amazon.com/sns/latest/dg/subscription-filter-policy-constraints.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    topic_name = ctx.unique_name("sim2real-xsvc-ornest-")
    topic_arn = sns.create_topic(Name=topic_name,
                                 Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))
    assert re.fullmatch(
        rf"arn:[^:]+:sns:{re.escape(ctx.region)}:{ctx.account}:{re.escape(topic_name)}",
        topic_arn), f"CreateTopic returned TopicArn {topic_arn!r} for topic {topic_name}"

    body_url, body_arn = _queue_for(ctx, sqs, topic_arn, "orb")
    full_url, full_arn = _queue_for(ctx, sqs, topic_arn, "orall")
    text = json.dumps(_POLICY)

    code, message = _refused(lambda: sns.subscribe(**_sub_args(
        topic_arn, body_arn, {"FilterPolicy": text})))
    assert (code, message) == ("InvalidParameter", _NESTED_REFUSAL), (
        f"an attribute-scoped $or branch holding an object was answered {code!r}: {message!r}")
    endpoints = _listed_endpoints(sns, topic_arn)
    assert body_arn not in endpoints, (
        f"the refused Subscribe left a subscription for the queue among {len(endpoints)}")

    sub = sns.subscribe(**_sub_args(topic_arn, body_arn, {
        "FilterPolicy": text, "FilterPolicyScope": "MessageBody"}))["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=sub), "NotFound"))
    whole = sns.subscribe(**_sub_args(topic_arn, full_arn, {}))["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=whole), "NotFound"))
    for label, sub_arn in (("filtered", sub), ("unfiltered", whole)):
        assert re.fullmatch(rf"{re.escape(topic_arn)}:{_UUID}", sub_arn), (
            f"Subscribe returned {label} SubscriptionArn {sub_arn!r}, not the topic ARN "
            "plus a UUID")

    attrs = sns.get_subscription_attributes(SubscriptionArn=sub)["Attributes"]
    assert json.loads(attrs["FilterPolicy"]) == _POLICY, (
        f"the body-scoped subscription holds {attrs['FilterPolicy']!r}, expected {_POLICY!r}")
    assert attrs["FilterPolicyScope"] == "MessageBody", (
        f"the subscription reports scope {attrs['FilterPolicyScope']!r}, expected 'MessageBody'")

    _filter_live(ctx, sns, sqs, topic_arn, body_url)

    case_of = {ctx.unique_name("b-"): label for label in _BODIES}
    admit = {m for m, label in case_of.items() if _BODIES[label][1]}
    start = time.monotonic()
    for marker, label in case_of.items():
        _post(sns, topic_arn, marker, _BODIES[label][0])

    on_full: set[str] = set()
    on_body: set[str] = set()
    while on_full != set(case_of) or not admit <= on_body:
        if time.monotonic() - start > 120:
            raise AssertionError(
                f"after 120 s: unfiltered {len(on_full)}/{len(case_of)}, filtered "
                f"{len(on_body & admit)}/{len(admit)} of the admitted bodies")
        on_full |= _markers(sqs, full_url) & set(case_of)
        on_body |= _markers(sqs, body_url) & set(case_of)
    took = time.monotonic() - start

    # Keep reading the filtered queue for three unfiltered latencies to catch a late mismatch.
    end = time.monotonic() + max(10.0, 3 * took)
    while time.monotonic() < end:
        on_body |= _markers(sqs, body_url) & set(case_of)

    got = sorted(case_of[m] for m in on_body)
    want = sorted(label for label, (_, ok) in _BODIES.items() if ok)
    assert got == want, f"the body-scoped $or delivered {got!r}; expected exactly {want!r}"
    assert on_full == set(case_of), (
        f"the unfiltered subscription received {len(on_full)} of {len(case_of)} bodies")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
