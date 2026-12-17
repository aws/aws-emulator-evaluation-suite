"""string-array-attribute-members-meet-prefix-and-numeric-policies-one-by-one."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "string-array-attribute-members-meet-prefix-and-numeric-policies-one-by-one"
GROUP = "filter-policy"
SERVICES = ["sns", "sqs"]

_POLICIES = {
    "prefix": {"labels": [{"prefix": "ord"}]},
    "numeric": {"sizes": [{"numeric": [">", 10]}]},
}

# label -> message attributes beyond the case label: (name, DataType, StringValue).
_CASES = {
    "array-member-has-prefix": [("labels", "String.Array", json.dumps(["misc", "order-7"]))],
    "array-member-contains-prefix-inside": [("labels", "String.Array", json.dumps(["misc", "border"]))],
    "scalar-has-prefix": [("labels", "String", "ordinal")],
    "array-member-above-bound": [("sizes", "String.Array", json.dumps([3, 12]))],
    "array-members-at-or-below-bound": [("sizes", "String.Array", json.dumps([3, 10]))],
    "empty-arrays": [("labels", "String.Array", "[]"), ("sizes", "String.Array", "[]")],
}
_EXPECTED = {
    "prefix": {"array-member-has-prefix", "scalar-has-prefix"},
    "numeric": {"array-member-above-bound"},
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes are swallowed."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _queue_for(ctx, sqs, topic_arn: str, role: str) -> tuple[str, str]:
    """A queue SNS may deliver to from this topic alone: (url, arn)."""
    url = sqs.create_queue(
        QueueName=ctx.unique_name(f"sim2real-xsvc-sarr-{role}-"),
        tags={"sim2real": CHECK},
    )["QueueUrl"]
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


def _subscribe(ctx, sns, topic_arn: str, queue_arn: str, policy: dict | None) -> str:
    attrs = {"RawMessageDelivery": "true"}
    if policy is not None:
        attrs["FilterPolicy"] = json.dumps(policy)
    sub = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn,
                        ReturnSubscriptionArn=True, Attributes=attrs)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda s=sub: sns.unsubscribe(SubscriptionArn=s), "NotFound"))
    return sub


def _drain(sqs, url: str) -> list[str]:
    """Bodies received in one long poll, deleted as they are read."""
    msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2).get("Messages", [])
    for m in msgs:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return [m["Body"] for m in msgs]


def _collect(sqs, url: str, want: set[str], budget_s: float = 90.0) -> tuple[float, list[str]]:
    """(seconds, bodies) once every label in ``want`` has arrived; raises when the budget runs out."""
    start = time.monotonic()
    seen: list[str] = []
    while not want <= set(seen):
        if time.monotonic() - start > budget_s:
            raise AssertionError(f"after {budget_s}s only {sorted(set(seen))!r} of {sorted(want)!r} arrived")
        seen.extend(_drain(sqs, url))
    return time.monotonic() - start, seen


def _absent_for(sqs, url: str, latency_s: float) -> list[str]:
    """Everything the queue yields over ``max(10 s, 3 L)``."""
    deadline = time.monotonic() + max(10.0, 3.0 * latency_s)
    seen: list[str] = []
    while time.monotonic() < deadline:
        seen.extend(_drain(sqs, url))
    return seen


@tags("axis:happy-path", "cap:c7", "concern:eventing", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A String.Array attribute meets `prefix` and `numeric` member by member: ["misc","order-7"]
    and the scalar "ordinal" pass `prefix ord`, [3,12] passes `> 10`, while "border", [3,10]
    and empty arrays are withheld.
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    topic_arn = sns.create_topic(
        Name=ctx.unique_name("sim2real-xsvc-sarr-"), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))

    urls = {}
    for role, policy in _POLICIES.items():
        url, arn = _queue_for(ctx, sqs, topic_arn, role[:3])
        _subscribe(ctx, sns, topic_arn, arn, policy)
        urls[role] = url
    control_url, control_arn = _queue_for(ctx, sqs, topic_arn, "ctl")
    _subscribe(ctx, sns, topic_arn, control_arn, None)

    for label, extra in _CASES.items():
        attrs = {"case": {"DataType": "String", "StringValue": label}}
        for name, dtype, value in extra:
            attrs[name] = {"DataType": dtype, "StringValue": value}
        sns.publish(TopicArn=topic_arn, Message=label, MessageAttributes=attrs)

    latency, control_seen = _collect(sqs, control_url, set(_CASES))
    assert sorted(set(control_seen)) == sorted(_CASES), (
        f"the unfiltered subscription received {sorted(set(control_seen))!r}, expected every case"
    )

    for role, want in _EXPECTED.items():
        _, seen = _collect(sqs, urls[role], want)
        seen.extend(_absent_for(sqs, urls[role], latency))
        assert sorted(set(seen)) == sorted(want), (
            f"{role} policy {_POLICIES[role]!r} received {sorted(set(seen))!r}, expected {sorted(want)!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
