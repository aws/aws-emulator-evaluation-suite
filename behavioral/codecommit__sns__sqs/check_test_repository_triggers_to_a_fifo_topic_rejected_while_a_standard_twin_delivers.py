"""test-repository-triggers-to-a-fifo-topic-rejected-while-a-standard-twin-delivers."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "test-repository-triggers-to-a-fifo-topic-rejected-while-a-standard-twin-delivers"
GROUP = "eventing"
SERVICES = ["codecommit", "sns", "sqs"]

_TAG = "trigger-fifo-topic"
_DELIVERY_BUDGET_S = 120.0
_FIFO_REFUSED = (
    "The SNS topic type is not valid. Amazon SNS FIFO (first in, first out) topics are not "
    "supported for CodeCommit triggers. Either choose an SNS topic that has its type set to "
    "Standard, or configure an Amazon EventBridge rule for CodeCommit events that has the SNS "
    "FIFO topic configured as its target."
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _queue(ctx, sqs, name: str, fifo: bool) -> tuple[str, str]:
    """A queue SNS may send to from any topic of this account: (queue_url, queue_arn)."""
    attributes = {"FifoQueue": "true"} if fifo else {}
    url = sqs.create_queue(QueueName=name, Attributes=attributes,
                           tags={"sim2real": _TAG})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url,
                                   AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": arn,
                       "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}],
    })})
    return url, arn


def _receive(sqs, queue_url: str) -> list:
    """Bodies received now, deleting what it reads."""
    got = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10,
                              WaitTimeSeconds=1).get("Messages") or []
    for message in got:
        sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=message["ReceiptHandle"])
    return [json.loads(m["Body"]) for m in got]


def _latency(observe, *, budget_s: float = _DELIVERY_BUDGET_S, poll_s: float = 1.0):
    """``(seconds, result)`` until ``observe()`` first returns something truthy."""
    start = time.monotonic()
    while True:
        result = observe()
        if result:
            return time.monotonic() - start, result
        if time.monotonic() - start > budget_s:
            raise AssertionError(f"the queue received nothing in {budget_s}s")
        time.sleep(poll_s)


def _absent_for(observe, latency_s: float, *, factor: float = 3.0, floor_s: float = 10.0,
                poll_s: float = 1.0) -> list:
    """Everything ``observe()`` returned over ``max(floor_s, factor * latency_s)`` seconds."""
    window = max(floor_s, factor * latency_s)
    deadline = time.monotonic() + window
    seen: list = []
    while True:
        seen.extend(observe())
        if time.monotonic() >= deadline:
            return seen
        time.sleep(poll_s)


@tags("axis:rejection", "cap:c1", "concern:eventing", "concern:negative-classes", "plane:data",
      "dp:api")
def run(ctx) -> None:
    """A trigger naming a FIFO topic is reported failed by TestRepositoryTriggers and its FIFO
    queue receives nothing, while a standard-topic twin in the same call delivers its record.

    Reference: https://docs.aws.amazon.com/codecommit/latest/userguide/how-to-notify-sns.html
    """
    cc = ctx.client("codecommit")
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    standard_topic = sns.create_topic(Name=ctx.unique_name("sim2real-xsvc-trs-"),
                                      Tags=[{"Key": "sim2real", "Value": _TAG}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=standard_topic), "NotFound"))
    fifo_topic = sns.create_topic(Name=ctx.unique_name("sim2real-xsvc-trf-") + ".fifo",
                                  Attributes={"FifoTopic": "true",
                                              "ContentBasedDeduplication": "true"},
                                  Tags=[{"Key": "sim2real", "Value": _TAG}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=fifo_topic), "NotFound"))

    standard_url, standard_arn = _queue(ctx, sqs, ctx.unique_name("sim2real-xsvc-trsq-"), False)
    fifo_url, fifo_arn = _queue(ctx, sqs, ctx.unique_name("sim2real-xsvc-trfq-") + ".fifo", True)
    for topic, arn in ((standard_topic, standard_arn), (fifo_topic, fifo_arn)):
        sub = sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=arn,
                            Attributes={"RawMessageDelivery": "true"},
                            ReturnSubscriptionArn=True)["SubscriptionArn"]
        ctx.on_cleanup(_teardown(lambda s=sub: sns.unsubscribe(SubscriptionArn=s), "NotFound"))

    # The FIFO path itself works: a publish with a group id reaches the FIFO queue.
    sns.publish(TopicArn=fifo_topic, Message=json.dumps({"probe": "fifo-path"}),
                MessageGroupId="g1")
    _l, bodies = _latency(lambda: _receive(sqs, fifo_url))
    assert bodies == [{"probe": "fifo-path"}], f"expected the FIFO probe, got {bodies!r}"

    repo = ctx.unique_name("sim2real-xsvc-trr-")
    cc.create_repository(repositoryName=repo, tags={"sim2real": _TAG})
    ctx.on_cleanup(lambda: cc.delete_repository(repositoryName=repo))

    standard = {"name": ctx.unique_name("sim2real-xsvc-std-"), "destinationArn": standard_topic,
                "branches": [], "events": ["all"]}
    fifo = {"name": ctx.unique_name("sim2real-xsvc-fif-"), "destinationArn": fifo_topic,
            "branches": [], "events": ["all"]}
    tested = cc.test_repository_triggers(repositoryName=repo, triggers=[standard, fifo])
    assert tested["successfulExecutions"] == [standard["name"]], (
        f"expected only the standard-topic trigger to succeed, got "
        f"{tested['successfulExecutions']!r} (failed: {tested['failedExecutions']!r})"
    )
    failures = [(f.get("trigger"), f.get("failureMessage")) for f in tested["failedExecutions"]]
    assert failures == [(fifo["name"], _FIFO_REFUSED)], (
        f"expected the FIFO-topic trigger to fail with its message, got {failures!r}"
    )

    latency, records = _latency(lambda: _receive(sqs, standard_url))
    assert [r["Records"][0]["eventTriggerName"] for r in records] == [standard["name"]], (
        f"expected one record from the standard-topic trigger, got {records!r}"
    )
    leaked = _absent_for(lambda: _receive(sqs, fifo_url), latency)
    assert leaked == [], f"expected nothing on the FIFO queue from the trigger, got {leaked!r}"
    waiting = sqs.get_queue_attributes(
        QueueUrl=fifo_url, AttributeNames=["ApproximateNumberOfMessages"],
    )["Attributes"]["ApproximateNumberOfMessages"]
    assert waiting == "0", f"expected the FIFO queue to hold no message, got {waiting!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
