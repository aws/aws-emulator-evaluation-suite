"""message-body-array-property-meets-anything-but-and-numeric-member-by-member."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "message-body-array-property-meets-anything-but-and-numeric-member-by-member"
GROUP = "filter-policy"
SERVICES = ["sns", "sqs"]

_POLICIES = {
    "anything-but": {"interests": [{"anything-but": ["rugby", "tennis"]}]},
    "numeric": {"scores": [{"numeric": [">=", 90]}]},
}

# label -> the JSON body properties published beside the label.
_CASES = {
    "one-unlisted-member": {"interests": ["rugby", "baseball"]},
    "only-listed-members": {"interests": ["rugby", "tennis"]},
    "single-listed-member": {"interests": ["rugby"]},
    "member-at-bound": {"scores": [40, 90]},
    "members-below-bound": {"scores": [40, 89.99]},
    "string-member-not-numeric": {"scores": ["95"]},
}
_EXPECTED = {
    "anything-but": {"one-unlisted-member"},
    "numeric": {"member-at-bound"},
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
        QueueName=ctx.unique_name(f"sim2real-xsvc-barr-{role}-"),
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
        attrs["FilterPolicyScope"] = "MessageBody"
    sub = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn,
                        ReturnSubscriptionArn=True, Attributes=attrs)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda s=sub: sns.unsubscribe(SubscriptionArn=s), "NotFound"))
    return sub


def _drain(sqs, url: str) -> list[str]:
    """Case labels of the bodies received in one long poll, deleted as they are read."""
    msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2).get("Messages", [])
    for m in msgs:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return [json.loads(m["Body"])["case"] for m in msgs]


def _collect(sqs, url: str, want: set[str], budget_s: float = 90.0) -> tuple[float, list[str]]:
    """(seconds, labels) once every label in ``want`` has arrived; raises when the budget runs out."""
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


@tags("axis:negative-delivery", "cap:c7", "concern:eventing", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """With FilterPolicyScope MessageBody, a body array meets each operator member by member:
    `anything-but [rugby, tennis]` passes only an array with an unlisted member, and `>= 90`
    passes [40, 90] but withholds [40, 89.99] and a string "95".
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    topic_arn = sns.create_topic(
        Name=ctx.unique_name("sim2real-xsvc-barr-"), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))

    urls = {}
    for role, policy in _POLICIES.items():
        url, arn = _queue_for(ctx, sqs, topic_arn, role[:3])
        _subscribe(ctx, sns, topic_arn, arn, policy)
        urls[role] = url
    control_url, control_arn = _queue_for(ctx, sqs, topic_arn, "ctl")
    _subscribe(ctx, sns, topic_arn, control_arn, None)

    for label, props in _CASES.items():
        sns.publish(TopicArn=topic_arn, Message=json.dumps({"case": label, **props}))

    latency, control_seen = _collect(sqs, control_url, set(_CASES))
    assert sorted(set(control_seen)) == sorted(_CASES), (
        f"the unfiltered subscription received {sorted(set(control_seen))!r}, expected every case"
    )

    for role, want in _EXPECTED.items():
        _, seen = _collect(sqs, urls[role], want)
        seen.extend(_absent_for(sqs, urls[role], latency))
        assert sorted(set(seen)) == sorted(want), (
            f"{role} body policy {_POLICIES[role]!r} received {sorted(set(seen))!r}, "
            f"expected {sorted(want)!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
