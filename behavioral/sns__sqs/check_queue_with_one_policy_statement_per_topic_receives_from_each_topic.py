"""queue-with-one-policy-statement-per-topic-receives-from-each-topic."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "queue-with-one-policy-statement-per-topic-receives-from-each-topic"
GROUP = "fan-in"
SERVICES = ["sns", "sqs"]

RECEIVE_WAIT_S = 90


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


def _statement(sid: str, queue_arn: str, topic_arn: str) -> dict:
    return {
        "Sid": sid,
        "Effect": "Allow",
        "Principal": {"Service": "sns.amazonaws.com"},
        "Action": "sqs:SendMessage",
        "Resource": queue_arn,
        "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}},
    }


def _drain(sqs, url: str, want: int) -> list[dict]:
    """Notification envelopes from the queue until ``want`` distinct ones arrived."""
    got: dict[str, dict] = {}
    deadline = time.monotonic() + RECEIVE_WAIT_S
    while len(got) < want:
        assert time.monotonic() < deadline, (
            f"only {len(got)} of {want} notifications arrived in {RECEIVE_WAIT_S}s: "
            f"{sorted(e['Message'] for e in got.values())!r}"
        )
        resp = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5)
        for m in resp.get("Messages", []):
            env = json.loads(m["Body"])
            got[env["MessageId"]] = env
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return list(got.values())


@tags("axis:happy-path", "cap:c7", "concern:eventing", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A queue subscribed to two topics, whose policy holds one statement per topic scoped by
    aws:SourceArn, receives each topic's notification stamped with that topic's ARN.
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-fanin-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    topics = {}
    for label in ("orders", "refunds"):
        arn = sns.create_topic(Name=ctx.unique_name(f"sim2real-xsvc-{label}-"),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
        ctx.on_cleanup(_teardown(lambda a=arn: sns.delete_topic(TopicArn=a), "NotFound"))
        topics[label] = arn

    policy = {
        "Version": "2012-10-17",
        "Statement": [_statement(f"From{label.capitalize()}", queue_arn, arn)
                      for label, arn in topics.items()],
    }
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})
    stored = json.loads(sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["Policy"])["Attributes"]["Policy"])
    stored_sources = sorted(s["Condition"]["ArnEquals"]["aws:SourceArn"]
                            for s in stored["Statement"])
    assert stored_sources == sorted(topics.values()), (
        f"the stored policy holds {len(stored_sources)} SourceArn-scoped statement(s), "
        f"{len(set(stored_sources) & set(topics.values()))} of them naming one of the two topics"
    )

    for label, arn in topics.items():
        sub = sns.subscribe(TopicArn=arn, Protocol="sqs", Endpoint=queue_arn,
                            ReturnSubscriptionArn=True)["SubscriptionArn"]
        ctx.on_cleanup(_teardown(lambda s=sub: sns.unsubscribe(SubscriptionArn=s), "NotFound"))

    published = {}
    for label, arn in topics.items():
        body = f"{label}-{ctx.unique_name('m-')}"
        published[sns.publish(TopicArn=arn, Message=body)["MessageId"]] = (arn, body)

    envelopes = _drain(sqs, url, len(published))
    got = {e["MessageId"]: (e["TopicArn"], e["Message"]) for e in envelopes}
    assert got == published, (
        f"the queue received {sorted(v[1] for v in got.values())!r} with topic match "
        f"{[got.get(k) == v for k, v in published.items()]!r}; expected one per topic"
    )
    assert all(e["Type"] == "Notification" for e in envelopes), (
        f"envelope types were {[e['Type'] for e in envelopes]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
