"""message-body-nested-or-under-an-object-delivers-either-branch-only-with-its-sibling."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "message-body-nested-or-under-an-object-delivers-either-branch-only-with-its-sibling"
GROUP = "filter-policy"
SERVICES = ["sns", "sqs"]

_POLICY = {
    "order": {
        "status": ["paid"],
        "$or": [
            {"channel": ["web"]},
            {"total": [{"numeric": [">=", 100]}]},
        ],
    }
}

_CASES = {
    "web-branch": ({"order": {"status": "paid", "channel": "web", "total": 20}}, True),
    "total-branch": ({"order": {"status": "paid", "channel": "store", "total": 150}}, True),
    "both-branches": ({"order": {"status": "paid", "channel": "web", "total": 300}}, True),
    "no-branch": ({"order": {"status": "paid", "channel": "store", "total": 20}}, False),
    "sibling-fails": ({"order": {"status": "refunded", "channel": "web", "total": 500}}, False),
    "branch-key-outside-object": (
        {"channel": "web", "order": {"status": "paid", "channel": "store", "total": 5}}, False),
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _queue_for(ctx, sqs, topic_arn: str, label: str) -> tuple[str, str]:
    """A queue of the check's own whose policy lets only this topic send to it."""
    name = ctx.unique_name(f"sim2real-xsvc-orbody-{label}-")
    url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist"))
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


def _drain(sqs, url: str) -> list[dict]:
    """Receive and delete whatever is waiting; each raw body parsed as JSON."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
    bodies = []
    for msg in got.get("Messages", []):
        bodies.append(json.loads(msg["Body"]))
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return bodies


def _collect_until(sqs, url: str, want: set[str], budget_s: float) -> tuple[float, set[str]]:
    """Seconds until every marker in ``want`` has arrived, and every marker seen meanwhile."""
    start = time.monotonic()
    seen: set[str] = set()
    while not want <= seen:
        if time.monotonic() - start > budget_s:
            raise AssertionError(
                f"after {budget_s}s the queue had {sorted(seen)!r}; still missing {sorted(want - seen)!r}")
        seen.update(b.get("case", "") for b in _drain(sqs, url))
    return time.monotonic() - start, seen


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:eventing", "dp:api", "plane:data")
def run(ctx) -> None:
    """Under FilterPolicyScope=MessageBody, an `$or` nested inside an object ANDs with its sibling key:
    a body matching either branch with the sibling delivers, and one missing the sibling, matching
    no branch, or carrying the branch key outside that object is withheld.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/and-or-logic.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    topic_arn = sns.create_topic(
        Name=ctx.unique_name("sim2real-xsvc-orbody-"),
        Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(lambda: sns.delete_topic(TopicArn=topic_arn))

    filtered_url, filtered_arn = _queue_for(ctx, sqs, topic_arn, "filtered")
    twin_url, twin_arn = _queue_for(ctx, sqs, topic_arn, "all")

    filtered_sub = sns.subscribe(
        TopicArn=topic_arn, Protocol="sqs", Endpoint=filtered_arn, ReturnSubscriptionArn=True,
        Attributes={"RawMessageDelivery": "true", "FilterPolicyScope": "MessageBody",
                    "FilterPolicy": json.dumps(_POLICY)})["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=filtered_sub), "NotFound"))
    twin_sub = sns.subscribe(
        TopicArn=topic_arn, Protocol="sqs", Endpoint=twin_arn, ReturnSubscriptionArn=True,
        Attributes={"RawMessageDelivery": "true"})["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=twin_sub), "NotFound"))

    attrs = sns.get_subscription_attributes(SubscriptionArn=filtered_sub)["Attributes"]
    assert attrs.get("FilterPolicyScope") == "MessageBody", (
        f"the subscription must keep FilterPolicyScope=MessageBody, got {attrs.get('FilterPolicyScope')!r}")
    assert json.loads(attrs["FilterPolicy"]) == _POLICY, (
        f"the nested $or policy must be stored as sent, got {attrs['FilterPolicy']!r}")

    # A matching probe is republished until it arrives, so the filtered path is known live.
    probe = {"case": "probe", "order": {"status": "paid", "channel": "web"}}
    for _ in range(10):
        sns.publish(TopicArn=topic_arn, Message=json.dumps(probe))
        if any(b.get("case") == "probe" for b in _drain(sqs, filtered_url) + _drain(sqs, filtered_url)):
            break
    else:
        raise AssertionError("a body matching the policy never reached the filtered queue")

    for case, (body, _) in _CASES.items():
        sns.publish(TopicArn=topic_arn, Message=json.dumps({**body, "case": case}))

    latency, twin_seen = _collect_until(sqs, twin_url, set(_CASES), 120.0)
    assert set(_CASES) <= twin_seen, f"the unfiltered queue must receive every body, got {sorted(twin_seen)!r}"

    want = {case for case, (_, delivers) in _CASES.items() if delivers}
    _, seen = _collect_until(sqs, filtered_url, want, 120.0)
    deadline = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < deadline:
        seen.update(b.get("case", "") for b in _drain(sqs, filtered_url))
    seen.discard("probe")

    assert seen == want, (
        f"the filtered queue must receive exactly {sorted(want)!r}; got {sorted(seen)!r}")
    withheld = {case for case, (_, delivers) in _CASES.items() if not delivers}
    assert not (seen & withheld), f"bodies the policy rejects were delivered: {sorted(seen & withheld)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
