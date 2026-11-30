"""test-repository-triggers-to-a-topic-denying-publish-rejected-and-delivers-nothing."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "test-repository-triggers-to-a-topic-denying-publish-rejected-and-delivers-nothing"
GROUP = "eventing"
SERVICES = ["codecommit", "sns", "sqs"]

_TAG = "trigger-deny-publish"
_DELIVERY_BUDGET_S = 120.0
_NO_ACCESS = ("AWS CodeCommit does not have access to the destination, the destination's KMS key "
              "or the destination does not exist.")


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


def _wired_pair(ctx, sns, sqs, label: str) -> tuple[str, str]:
    """A topic delivering to its own queue: (topic_arn, queue_url)."""
    topic_arn = sns.create_topic(Name=ctx.unique_name(f"sim2real-xsvc-{label}t-"),
                                 Tags=[{"Key": "sim2real", "Value": _TAG}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))
    queue_url = sqs.create_queue(QueueName=ctx.unique_name(f"sim2real-xsvc-{label}q-"),
                                 tags={"sim2real": _TAG})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=queue_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url,
                                         AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sqs.set_queue_attributes(QueueUrl=queue_url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": queue_arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}}}],
    })})
    sub_arn = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn,
                            ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=sub_arn), "NotFound"))
    return topic_arn, queue_url


def _trigger_names(sqs, queue_url: str) -> list:
    """eventTriggerName of every CodeCommit record received now, deleting what it reads."""
    names = []
    got = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10,
                              WaitTimeSeconds=1).get("Messages") or []
    for message in got:
        sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=message["ReceiptHandle"])
        for record in json.loads(json.loads(message["Body"])["Message"])["Records"]:
            names.append(record.get("eventTriggerName"))
    return names


def _latency(observe, *, budget_s: float = _DELIVERY_BUDGET_S, poll_s: float = 1.0):
    """``(seconds, result)`` until ``observe()`` first returns something truthy."""
    start = time.monotonic()
    while True:
        result = observe()
        if result:
            return time.monotonic() - start, result
        if time.monotonic() - start > budget_s:
            raise AssertionError(f"the control queue received nothing in {budget_s}s")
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


@tags("axis:rejection", "cap:c7", "concern:eventing", "concern:negative-classes", "plane:data",
      "dp:api")
def run(ctx) -> None:
    """A trigger whose topic policy denies sns:Publish is reported failed by TestRepositoryTriggers
    and its queue receives nothing while a twin trigger delivers; removing the deny restores it.

    Reference: https://docs.aws.amazon.com/codecommit/latest/APIReference/API_TestRepositoryTriggers.html
    Reference: https://docs.aws.amazon.com/sns/latest/dg/sns-access-policy-language-api-permissions-reference.html
    """
    cc = ctx.client("codecommit")
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    control_topic, control_queue = _wired_pair(ctx, sns, sqs, "trc")
    denied_topic, denied_queue = _wired_pair(ctx, sns, sqs, "trd")

    owner_policy = sns.get_topic_attributes(TopicArn=denied_topic)["Attributes"]["Policy"]
    deny = {"Sid": "DenyPublish", "Effect": "Deny", "Principal": "*",
            "Action": "sns:Publish", "Resource": denied_topic}
    with_deny = json.loads(owner_policy)
    with_deny["Statement"].append(deny)
    sns.set_topic_attributes(TopicArn=denied_topic, AttributeName="Policy",
                             AttributeValue=json.dumps(with_deny))
    read_back = json.loads(
        sns.get_topic_attributes(TopicArn=denied_topic)["Attributes"]["Policy"])
    assert deny in read_back["Statement"], (
        f"expected the topic policy to hold the deny statement, got {read_back!r}"
    )

    repo = ctx.unique_name("sim2real-xsvc-trr-")
    cc.create_repository(repositoryName=repo, tags={"sim2real": _TAG})
    ctx.on_cleanup(lambda: cc.delete_repository(repositoryName=repo))

    control = {"name": ctx.unique_name("sim2real-xsvc-ctl-"), "destinationArn": control_topic,
               "branches": [], "events": ["all"]}
    denied = {"name": ctx.unique_name("sim2real-xsvc-den-"), "destinationArn": denied_topic,
              "branches": [], "events": ["all"]}
    tested = cc.test_repository_triggers(repositoryName=repo, triggers=[control, denied])
    assert tested["successfulExecutions"] == [control["name"]], (
        f"expected only the control trigger to succeed, got {tested['successfulExecutions']!r} "
        f"(failed: {tested['failedExecutions']!r})"
    )
    failures = [(f.get("trigger"), f.get("failureMessage")) for f in tested["failedExecutions"]]
    assert failures == [(denied["name"], _NO_ACCESS)], (
        f"expected the denied trigger to fail with its message, got {failures!r}"
    )

    # The control trigger's delivery is the barrier: the denied one would have taken the same trip.
    latency, names = _latency(lambda: _trigger_names(sqs, control_queue))
    assert names == [control["name"]], f"expected one control record, got {names!r}"
    leaked = _absent_for(lambda: _trigger_names(sqs, denied_queue), latency)
    assert leaked == [], (
        f"expected no record on the queue behind the denying topic, got {leaked!r}"
    )
    depth = sqs.get_queue_attributes(
        QueueUrl=denied_queue,
        AttributeNames=["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"],
    )["Attributes"]
    assert depth == {"ApproximateNumberOfMessages": "0",
                     "ApproximateNumberOfMessagesNotVisible": "0"}, (
        f"expected the queue behind the denying topic to hold no message, got {depth!r}"
    )

    # Restore: drop only the deny; the identical trigger now succeeds and delivers.
    sns.set_topic_attributes(TopicArn=denied_topic, AttributeName="Policy",
                             AttributeValue=owner_policy)
    for attempt in range(8):
        retried = cc.test_repository_triggers(repositoryName=repo, triggers=[denied])
        if retried["successfulExecutions"] == [denied["name"]]:
            break
        time.sleep(min(2 ** attempt, 15))  # topic policy changes take a moment to apply
    assert (retried["successfulExecutions"], retried["failedExecutions"]) == (
        [denied["name"]], []), (
        f"expected the trigger to succeed once the deny was removed, got "
        f"successful={retried['successfulExecutions']!r} failed={retried['failedExecutions']!r}"
    )
    _latency_after, names = _latency(lambda: _trigger_names(sqs, denied_queue))
    assert set(names) == {denied["name"]}, (
        f"expected the restored trigger's record on its queue, got {names!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
