"""message-body-filter-literals-match-only-their-own-json-type."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "message-body-filter-literals-match-only-their-own-json-type"
GROUP = "filter-policy"
SERVICES = ["sns"]

# One filter per JSON literal kind: the policy value, and the string spelling of the same value.
_CASES = {
    "boolean": (True, "true"),
    "null": (None, "null"),
    "number": (42, "42"),
}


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
        QueueName=ctx.unique_name(f"sim2real-lit-{label}-"),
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


def _subscribe(ctx, sns, topic_arn: str, queue_arn: str, policy: dict | None) -> str:
    attrs = {"RawMessageDelivery": "true"}
    if policy is not None:
        attrs["FilterPolicy"] = json.dumps(policy)
        attrs["FilterPolicyScope"] = "MessageBody"
    sub = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn,
                        Attributes=attrs, ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda s=sub: sns.unsubscribe(SubscriptionArn=s), "NotFound"))
    assert re.fullmatch(rf"{re.escape(topic_arn)}:[0-9a-f-]{{36}}", sub), (
        f"an SQS subscription ARN must be the topic ARN plus a UUID, got shape {sub.split(':')[:5]!r}"
    )
    return sub


def _ids(sqs, url: str) -> set[str]:
    """The ``id`` of every JSON body received in one short long-poll; each message is deleted."""
    got = set()
    for m in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1).get("Messages", []):
        got.add(json.loads(m["Body"])["id"])
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return got


def _budget(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(10.0, min(cap, left - 60.0))


@tags("axis:negative-delivery", "cap:c7", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A message-body filter listing true, null or a number matches that JSON literal only: a body
    carrying the same value as a string ("true", "null", "42") is withheld.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/subscription-filter-policy-constraints.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    topic_arn = sns.create_topic(Name=ctx.unique_name("sim2real-lit-topic-"),
                                 Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))
    assert re.fullmatch(rf"arn:[^:]+:sns:{re.escape(ctx.region)}:{ctx.account}:sim2real-lit-topic-.+",
                        topic_arn), f"CreateTopic returned an ARN of an unexpected shape: {topic_arn.split(':')[:5]!r}"

    control_url, control_arn = _queue(ctx, sqs, topic_arn, "all")
    _subscribe(ctx, sns, topic_arn, control_arn, None)
    filtered: dict[str, str] = {}
    for kind, (literal, _) in _CASES.items():
        url, arn = _queue(ctx, sqs, topic_arn, kind)
        _subscribe(ctx, sns, topic_arn, arn, {kind: [literal]})
        filtered[kind] = url

    # Typed bodies are published until each filter has delivered its own; that also proves it live.
    typed: dict[str, set[str]] = {kind: set() for kind in _CASES}
    pending = set(_CASES)
    for _ in range(8):
        for kind in sorted(pending):
            body_id = ctx.unique_name(f"typed-{kind}-")
            typed[kind].add(body_id)
            sns.publish(TopicArn=topic_arn, Message=json.dumps({"id": body_id, kind: _CASES[kind][0]}))
        deadline = time.monotonic() + 20
        while pending and time.monotonic() < deadline:
            for kind in sorted(pending):
                if _ids(sqs, filtered[kind]) & typed[kind]:
                    pending.discard(kind)
        if not pending:
            break
    assert not pending, f"filters {sorted(pending)!r} never delivered a body carrying their own JSON literal"

    spelled = {kind: ctx.unique_name(f"string-{kind}-") for kind in _CASES}
    for kind, body_id in spelled.items():
        sns.publish(TopicArn=topic_arn, Message=json.dumps({"id": body_id, kind: _CASES[kind][1]}))

    budget = _budget(ctx, 120.0)
    start = time.monotonic()
    control_seen: set[str] = set()
    seen: dict[str, set[str]] = {kind: set() for kind in _CASES}
    while not set(spelled.values()) <= control_seen:
        if time.monotonic() - start > budget:
            raise AssertionError(
                f"the unfiltered queue never received every string-spelled body in {budget:.0f}s; "
                f"missing {sorted(set(spelled.values()) - control_seen)!r}"
            )
        control_seen |= _ids(sqs, control_url)
        for kind, url in filtered.items():
            seen[kind] |= _ids(sqs, url)
    latency = time.monotonic() - start

    window = max(10.0, 3.0 * latency)
    deadline = time.monotonic() + window
    while time.monotonic() < deadline:
        for kind, url in filtered.items():
            seen[kind] |= _ids(sqs, url)

    for kind, body_id in spelled.items():
        assert body_id not in seen[kind], (
            f"the filter listing the JSON {kind} {json.dumps(_CASES[kind][0])} delivered the body whose "
            f"value was the string {_CASES[kind][1]!r}"
        )

    # A typed body published after the window still reaches each filter: the filters kept matching.
    again = {kind: ctx.unique_name(f"again-{kind}-") for kind in _CASES}
    for kind, body_id in again.items():
        sns.publish(TopicArn=topic_arn, Message=json.dumps({"id": body_id, kind: _CASES[kind][0]}))
    start = time.monotonic()
    while any(again[kind] not in seen[kind] for kind in _CASES):
        if time.monotonic() - start > budget:
            missing = sorted(kind for kind in _CASES if again[kind] not in seen[kind])
            raise AssertionError(f"filters {missing!r} stopped delivering their own JSON literal")
        for kind, url in filtered.items():
            seen[kind] |= _ids(sqs, url)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
