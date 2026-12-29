"""replay-ending-point-withholds-messages-archived-after-it."""
from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "replay-ending-point-withholds-messages-archived-after-it"
GROUP = "archive"
SERVICES = ["sns"]

_SCENARIO = "sns-replay-ending-point"


def _gone_ok(undo, *codes: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in codes:
                return
            raise
    return run_undo


def _until(read, done, *, seconds: float, what: str):
    """Read until ``done(value)``; raises with the last value once ``seconds`` pass."""
    end = time.monotonic() + seconds
    value = read()
    while not done(value):
        if time.monotonic() > end:
            raise AssertionError(f"{what}: still {value!r} after {seconds}s")
        time.sleep(2)
        value = read()
    return value


def _fifo_queue(ctx, sqs, topic_arn: str, tag: str) -> tuple[str, str]:
    """A FIFO queue that accepts sends from this topic only: (url, arn)."""
    name = ctx.unique_name(f"sim2real-rpe-{tag}-") + ".fifo"
    url = sqs.create_queue(QueueName=name, Attributes={"FifoQueue": "true"},
                           tags={"sim2real": _SCENARIO})["QueueUrl"]
    ctx.on_cleanup(_gone_ok(lambda u=url: sqs.delete_queue(QueueUrl=u),
                            "AWS.SimpleQueueService.NonExistentQueue"))
    arn = f"arn:aws:sqs:{ctx.region}:{ctx.account}:{name}"
    got = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]
    assert got.get("QueueArn") == arn, f"queue ARN read back as {got!r}, expected {arn!r}"
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}}}],
    })})
    return url, arn


def _take(sqs, url: str) -> list[dict]:
    out = []
    for m in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                 WaitTimeSeconds=2).get("Messages", []):
        out.append(json.loads(m["Body"]))
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return out


def _stamp(text: str) -> datetime:
    return datetime.strptime(text, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A ReplayPolicy with an EndingPoint replays only archived messages published up to that
    instant: the message before it is redelivered and the one published after it is not.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/message-archiving-and-replay-subscriber.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-rpe-") + ".fifo"
    topic = sns.create_topic(
        Name=name, Tags=[{"Key": "sim2real", "Value": _SCENARIO}],
        Attributes={"FifoTopic": "true",
                    "ArchivePolicy": json.dumps({"MessageRetentionPeriod": "1"})})["TopicArn"]
    ctx.on_cleanup(_gone_ok(lambda a=topic: sns.delete_topic(TopicArn=a), "NotFound"))
    # An archiving topic refuses DeleteTopic, so archiving is switched off first (LIFO).
    ctx.on_cleanup(_gone_ok(lambda a=topic: sns.set_topic_attributes(
        TopicArn=a, AttributeName="ArchivePolicy", AttributeValue="{}"), "NotFound"))
    assert topic == f"arn:aws:sns:{ctx.region}:{ctx.account}:{name}", f"TopicArn {topic!r}"
    start = _until(
        lambda: sns.get_topic_attributes(TopicArn=topic)["Attributes"].get("BeginningArchiveTime"),
        bool, seconds=60, what="BeginningArchiveTime of the archiving topic")
    try:
        _stamp(start)
    except ValueError:
        raise AssertionError(
            f"BeginningArchiveTime {start!r} is not a UTC timestamp with milliseconds"
        ) from None

    # A live subscriber reads the Timestamp SNS gave each message, so the ending point is set
    # from the service's own clock rather than the caller's.
    live_url, live_arn = _fifo_queue(ctx, sqs, topic, "live")
    live_sub = sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=live_arn,
                             ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_gone_ok(lambda s=live_sub: sns.unsubscribe(SubscriptionArn=s), "NotFound"))
    assert live_sub.startswith(topic + ":"), f"SubscriptionArn {live_sub!r} is not under the topic"

    def publish_seen(body: str) -> dict:
        sns.publish(TopicArn=topic, Message=body, MessageGroupId="ledger",
                    MessageDeduplicationId=body)
        got: list[dict] = []
        _until(lambda: got.extend(_take(sqs, live_url)) or [e for e in got if e["Message"] == body],
               bool, seconds=120, what=f"live delivery of {body!r}")
        return next(e for e in got if e["Message"] == body)

    # A new subscription joins the delivery path shortly after Subscribe returns, so warm-up
    # messages are published until one reaches the live queue; each is archived as well.
    warmups: list[str] = []
    seen_live: list[dict] = []
    end = time.monotonic() + 120
    while not any(e["Message"] in warmups for e in seen_live):
        if time.monotonic() > end:
            raise AssertionError(f"no warm-up message reached the live queue in 120s: {warmups!r}")
        warmups.append(ctx.unique_name("sim2real-warm-"))
        sns.publish(TopicArn=topic, Message=warmups[-1], MessageGroupId="ledger",
                    MessageDeduplicationId=warmups[-1])
        for _ in range(5):
            seen_live.extend(_take(sqs, live_url))

    early = ctx.unique_name("sim2real-early-")
    early_env = publish_seen(early)
    ending = _stamp(early_env["Timestamp"]) + timedelta(seconds=1)
    # fixed-wait: puts the second publish clearly after the ending point on the service's clock
    time.sleep(3)
    late = ctx.unique_name("sim2real-late-")
    late_env = publish_seen(late)
    assert _stamp(late_env["Timestamp"]) > ending, (
        f"the second message's Timestamp {late_env['Timestamp']!r} is not after {ending!r}"
    )

    stop = ending.strftime("%Y-%m-%dT%H:%M:%S.") + f"{ending.microsecond // 1000:03d}Z"
    replay_url, replay_arn = _fifo_queue(ctx, sqs, topic, "replay")
    policy = {"PointType": "Timestamp", "StartingPoint": start, "EndingPoint": stop}
    sub = sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=replay_arn,
                        ReturnSubscriptionArn=True,
                        Attributes={"ReplayPolicy": json.dumps(policy)})["SubscriptionArn"]
    ctx.on_cleanup(_gone_ok(lambda s=sub: sns.unsubscribe(SubscriptionArn=s), "NotFound"))
    assert sub.startswith(topic + ":"), f"SubscriptionArn {sub!r} is not under the topic"

    replayed: list[dict] = []
    _until(lambda: replayed.extend(_take(sqs, replay_url)) or
           {early, *warmups} <= {e["Message"] for e in replayed},
           bool, seconds=180, what="replay of the message published before the ending point")
    _until(lambda: sns.get_subscription_attributes(
        SubscriptionArn=sub)["Attributes"].get("ReplayStatus"),
        lambda v: v == "Completed", seconds=120, what="ReplayStatus of the bounded replay")
    # The early message and the late one share a group, so FIFO order would have put the late
    # one right behind the early one; a further read window catches a late arrival too.
    window = time.monotonic() + 20
    while time.monotonic() < window:
        replayed.extend(_take(sqs, replay_url))
    bodies = [e["Message"] for e in replayed]
    assert late not in bodies, (
        f"the replay delivered the message published after its EndingPoint: {bodies!r}"
    )
    expected = set(warmups) | {early}
    assert set(bodies) == expected, (
        f"the bounded replay delivered {bodies!r}, expected {sorted(expected)!r}"
    )
    stored = json.loads(sns.get_subscription_attributes(
        SubscriptionArn=sub)["Attributes"].get("ReplayPolicy", "{}"))
    assert stored == policy, f"ReplayPolicy read back as {stored!r}, not {policy!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
