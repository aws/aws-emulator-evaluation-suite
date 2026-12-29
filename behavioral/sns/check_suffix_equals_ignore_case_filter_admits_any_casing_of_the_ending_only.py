"""suffix-equals-ignore-case-filter-admits-any-casing-of-the-ending-only."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "suffix-equals-ignore-case-filter-admits-any-casing-of-the-ending-only"
GROUP = "filter-policy"
SERVICES = ["sns"]

_POLICY = {"host": [{"suffix": {"equals-ignore-case": ".Example.COM"}}]}
# host value per probe -> whether the policy admits it
_PROBES = {
    "lower": ("api.example.com", True),
    "upper": ("WWW.EXAMPLE.COM", True),
    "bare": (".example.com", True),
    "inner": ("example.com.test", False),
    "no-dot": ("myexample.com", False),
    "trailing-space": ("api.example.com ", False),
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drain(sqs, url: str) -> list[dict]:
    """Receive one batch, delete it, and return each delivered notification's parsed body."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
    out = []
    for m in got.get("Messages", []):
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
        envelope = json.loads(m["Body"])
        out.append(json.loads(envelope["Message"]))
    return out


_DEPTH = ("ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible",
          "ApproximateNumberOfMessagesDelayed")


def _depth(sqs, url: str) -> dict[str, int]:
    """The queue's own visible, in-flight and delayed message counters."""
    attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=list(_DEPTH))["Attributes"]
    return {name: int(attrs[name]) for name in _DEPTH}


def _queue(ctx, sqs, name: str, topic_arn: str) -> tuple[str, str]:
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


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A suffix filter wrapping equals-ignore-case admits a value ending in the suffix in any
    casing and withholds a value holding it elsewhere, or not quite at its end.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/string-value-matching.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    topic_arn = sns.create_topic(Name=ctx.unique_name("sim2real-sfic-"),
                                 Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(lambda t=topic_arn: sns.delete_topic(TopicArn=t))
    assert topic_arn.startswith(f"arn:aws:sns:{ctx.region}:{ctx.account}:sim2real-sfic-"), (
        f"unexpected topic ARN shape {topic_arn!r}")

    url, queue_arn = _queue(ctx, sqs, ctx.unique_name("sim2real-sfic-q-"), topic_arn)
    sub_arn = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn,
                            Attributes={"FilterPolicy": json.dumps(_POLICY)},
                            ReturnSubscriptionArn=True)["SubscriptionArn"]
    assert sub_arn.startswith(f"{topic_arn}:"), f"subscription ARN {sub_arn!r} is not under the topic"

    stored = sns.get_subscription_attributes(SubscriptionArn=sub_arn)["Attributes"].get("FilterPolicy")
    assert stored is not None and json.loads(stored) == _POLICY, (
        f"stored FilterPolicy {stored!r} differs from the submitted {_POLICY!r}")

    def publish(probe: str, host: str | None) -> None:
        attrs = {} if host is None else {"host": {"DataType": "String", "StringValue": host}}
        sns.publish(TopicArn=topic_arn, Message=json.dumps({"probe": probe}), MessageAttributes=attrs)

    # Warm the subscription with an admitted value until one copy arrives.
    received: list[dict] = []
    warmed = False
    for attempt in range(10):
        publish(f"warm-{attempt}", "warm.EXAMPLE.com")
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline and not warmed:
            received.extend(_drain(sqs, url))
            warmed = any(r["probe"].startswith("warm-") for r in received)
        if warmed:
            break
    assert warmed, "no warm-up notification with an admitted host reached the queue"

    for probe, (host, _) in _PROBES.items():
        publish(probe, host)
    publish("absent-attribute", None)
    admitted = {p for p, (_, ok) in _PROBES.items() if ok}

    start = time.monotonic()
    left = ctx.time_left()
    left = 240.0 if left is None else left
    cap = max(20.0, min(120.0, left - 60))
    seen: set[str] = set()
    while not admitted <= seen:
        assert time.monotonic() - start < cap, (
            f"admitted probes {sorted(admitted - seen)!r} never arrived; got {sorted(seen)!r}")
        seen |= {r["probe"] for r in _drain(sqs, url)}
    latency = time.monotonic() - start

    # Hold the withheld probes' absence for three times the admitted probes' delivery latency.
    window_end = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < window_end:
        seen |= {r["probe"] for r in _drain(sqs, url)}
    # The queue's counters see a copy still delayed or not yet visible to a receive.
    depth = _depth(sqs, url)
    for _ in range(10):
        if not any(depth.values()):
            break
        seen |= {r["probe"] for r in _drain(sqs, url)}
        time.sleep(2)
        depth = _depth(sqs, url)
    delivered = {p for p in seen if not p.startswith("warm-")}
    assert delivered == admitted, (
        f"delivered probes {sorted(delivered)!r}, expected exactly {sorted(admitted)!r}")
    assert not any(depth.values()), f"the queue still counts undelivered copies: {depth!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
