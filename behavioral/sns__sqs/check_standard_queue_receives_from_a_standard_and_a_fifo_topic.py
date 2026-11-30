"""standard-queue-receives-from-a-standard-and-a-fifo-topic."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "standard-queue-receives-from-a-standard-and-a-fifo-topic"
GROUP = "topic-types"
SERVICES = ["sns", "sqs"]

RECEIVE_WAIT_S = 90
_ORDERED = 3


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


def _queue(ctx, sqs, fifo: bool) -> tuple[str, str]:
    name = ctx.unique_name("sim2real-xsvc-tt-") + (".fifo" if fifo else "")
    attrs = {"FifoQueue": "true"} if fifo else {}
    url = sqs.create_queue(QueueName=name, Attributes=attrs, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return url, arn


def _topic(ctx, sns, fifo: bool) -> str:
    name = ctx.unique_name("sim2real-xsvc-tt-") + (".fifo" if fifo else "")
    attrs = {"FifoTopic": "true"} if fifo else {}
    arn = sns.create_topic(Name=name, Attributes=attrs,
                           Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=arn), "NotFound"))
    return arn


def _allow_topics(sqs, url: str, queue_arn: str, topic_arns: list[str]) -> None:
    statements = [{
        "Sid": f"Topic{i}",
        "Effect": "Allow",
        "Principal": {"Service": "sns.amazonaws.com"},
        "Action": "sqs:SendMessage",
        "Resource": queue_arn,
        "Condition": {"ArnEquals": {"aws:SourceArn": arn}},
    } for i, arn in enumerate(topic_arns)]
    policy = {"Version": "2012-10-17", "Statement": statements}
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})


def _receive(sqs, url: str, want: int) -> list[tuple[dict, dict]]:
    """(envelope, system attributes) pairs in receive order until ``want`` distinct ones arrived."""
    got: list[tuple[dict, dict]] = []
    ids: set[str] = set()
    deadline = time.monotonic() + RECEIVE_WAIT_S
    while len(ids) < want:
        assert time.monotonic() < deadline, (
            f"only {len(ids)} of {want} notifications arrived in {RECEIVE_WAIT_S}s"
        )
        resp = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5,
                                   MessageSystemAttributeNames=["MessageGroupId"])
        for m in resp.get("Messages", []):
            env = json.loads(m["Body"])
            if env["MessageId"] not in ids:
                ids.add(env["MessageId"])
                got.append((env, m.get("Attributes", {})))
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return got


@tags("axis:happy-path", "cap:c2", "concern:eventing", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A standard queue receives from both a standard and a FIFO topic, and a FIFO queue on the
    FIFO topic gets its group's notifications in publish order with their sequence numbers.
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    std_url, std_arn = _queue(ctx, sqs, fifo=False)
    fifo_url, fifo_arn = _queue(ctx, sqs, fifo=True)
    std_topic = _topic(ctx, sns, fifo=False)
    fifo_topic = _topic(ctx, sns, fifo=True)
    _allow_topics(sqs, std_url, std_arn, [std_topic, fifo_topic])
    _allow_topics(sqs, fifo_url, fifo_arn, [fifo_topic])

    for topic, endpoint in ((std_topic, std_arn), (fifo_topic, std_arn), (fifo_topic, fifo_arn)):
        sub = sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=endpoint,
                            ReturnSubscriptionArn=True)["SubscriptionArn"]
        ctx.on_cleanup(_teardown(lambda s=sub: sns.unsubscribe(SubscriptionArn=s), "NotFound"))

    std_msg = sns.publish(TopicArn=std_topic, Message="standard-topic-note")["MessageId"]
    ordered = []
    for i in range(_ORDERED):
        resp = sns.publish(TopicArn=fifo_topic, Message=f"step-{i}", MessageGroupId="order-7",
                           MessageDeduplicationId=f"step-{i}-{ctx.unique_name('d')}")
        ordered.append((resp["MessageId"], f"step-{i}", resp["SequenceNumber"]))

    on_std = {e["MessageId"]: (e["TopicArn"], e["Message"]) for e, _ in
              _receive(sqs, std_url, 1 + _ORDERED)}
    want_std = {std_msg: (std_topic, "standard-topic-note")}
    want_std.update({mid: (fifo_topic, body) for mid, body, _ in ordered})
    assert on_std == want_std, (
        f"the standard queue received {sorted(v[1] for v in on_std.values())!r}, topic match "
        f"{[on_std.get(k) == v for k, v in want_std.items()]!r}; expected one note from the "
        f"standard topic and {_ORDERED} from the FIFO topic"
    )

    on_fifo = _receive(sqs, fifo_url, _ORDERED)
    seq = [(e["MessageId"], e["Message"], e.get("SequenceNumber")) for e, _ in on_fifo]
    assert seq == ordered, (
        f"the FIFO queue received {[(b, s) for _, b, s in seq]!r}, expected "
        f"{[(b, s) for _, b, s in ordered]!r} in publish order"
    )
    groups = [a.get("MessageGroupId") for _, a in on_fifo]
    assert groups == ["order-7"] * _ORDERED, f"FIFO queue message groups were {groups!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
