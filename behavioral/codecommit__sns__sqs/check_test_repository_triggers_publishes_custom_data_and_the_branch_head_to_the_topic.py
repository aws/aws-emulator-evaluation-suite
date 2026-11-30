"""test-repository-triggers-publishes-custom-data-and-the-branch-head-to-the-topic."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "test-repository-triggers-publishes-custom-data-and-the-branch-head-to-the-topic"
GROUP = "eventing"
SERVICES = ["codecommit", "sns", "sqs"]

_TAG = "trigger-test-payload"
_DELIVERY_BUDGET_S = 120.0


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


def _await_one(sqs, queue_url: str, trigger_name: str) -> tuple[dict, dict]:
    """The single SNS envelope and CodeCommit record naming ``trigger_name``; raises on timeout."""
    deadline = time.monotonic() + _DELIVERY_BUDGET_S
    while True:
        got = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10,
                                  WaitTimeSeconds=2).get("Messages") or []
        for message in got:
            sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=message["ReceiptHandle"])
            envelope = json.loads(message["Body"])
            records = json.loads(envelope["Message"])["Records"]
            named = [r for r in records if r.get("eventTriggerName") == trigger_name]
            if named:
                assert len(records) == 1, (
                    f"expected one record per test notification, got {len(records)}: {records!r}"
                )
                return envelope, named[0]
        if time.monotonic() > deadline:
            raise AssertionError(
                f"no notification for trigger {trigger_name!r} reached the subscribed queue "
                f"within {_DELIVERY_BUDGET_S}s"
            )


@tags("axis:happy-path", "cap:c1", "concern:eventing", "concern:data-plane", "plane:data",
      "dp:api")
def run(ctx) -> None:
    """TestRepositoryTriggers publishes one TriggerEventTest record carrying the trigger's customData
    to its topic, for an empty repository too, and once a branch exists the record names its head.

    Reference: https://docs.aws.amazon.com/codecommit/latest/APIReference/API_TestRepositoryTriggers.html
    Reference: https://docs.aws.amazon.com/codecommit/latest/userguide/how-to-notify-sns.html
    """
    cc = ctx.client("codecommit")
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    topic_arn = sns.create_topic(Name=ctx.unique_name("sim2real-xsvc-trt-"),
                                 Tags=[{"Key": "sim2real", "Value": _TAG}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))

    queue_url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-trq-"),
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

    repo = ctx.unique_name("sim2real-xsvc-trr-")
    repo_arn = cc.create_repository(repositoryName=repo,
                                    tags={"sim2real": _TAG})["repositoryMetadata"]["Arn"]
    ctx.on_cleanup(lambda: cc.delete_repository(repositoryName=repo))

    # Leg 1: an empty repository has no commit, so the record is built from generated data.
    empty_trigger = {"name": ctx.unique_name("sim2real-xsvc-trn-"), "destinationArn": topic_arn,
                     "customData": "build=empty-repository", "branches": [],
                     "events": ["all"]}
    tested = cc.test_repository_triggers(repositoryName=repo, triggers=[empty_trigger])
    assert (tested["successfulExecutions"], tested["failedExecutions"]) == (
        [empty_trigger["name"]], []), (
        f"expected the empty-repository test to succeed for exactly its trigger, got "
        f"successful={tested['successfulExecutions']!r} failed={tested['failedExecutions']!r}"
    )
    envelope, record = _await_one(sqs, queue_url, empty_trigger["name"])
    assert envelope["TopicArn"] == topic_arn, (
        f"expected the notification to come from the trigger's topic, got {envelope['TopicArn']!r}"
    )
    assert (record["eventName"], record["eventSource"], record["eventSourceARN"]) == (
        "TriggerEventTest", "aws:codecommit", repo_arn), (
        f"expected a TriggerEventTest record from this repository, got {record!r}"
    )
    assert record["customData"] == empty_trigger["customData"], (
        f"expected customData {empty_trigger['customData']!r}, got {record.get('customData')!r}"
    )

    # Leg 2: once main holds a commit, the test record is built from the repository itself.
    head = cc.put_file(repositoryName=repo, branchName="main", filePath="README.md",
                       fileContent=b"trigger test\n", commitMessage="first")["commitId"]
    head_trigger = {"name": ctx.unique_name("sim2real-xsvc-trn-"), "destinationArn": topic_arn,
                    "customData": "build=main-head", "branches": ["main"],
                    "events": ["updateReference"]}
    tested = cc.test_repository_triggers(repositoryName=repo, triggers=[head_trigger])
    assert (tested["successfulExecutions"], tested["failedExecutions"]) == (
        [head_trigger["name"]], []), (
        f"expected the test on a repository with a commit to succeed, got "
        f"successful={tested['successfulExecutions']!r} failed={tested['failedExecutions']!r}"
    )
    envelope, record = _await_one(sqs, queue_url, head_trigger["name"])
    assert envelope["TopicArn"] == topic_arn, (
        f"expected the head notification to come from the trigger's topic, got "
        f"{envelope['TopicArn']!r}"
    )
    assert (record["eventName"], record["eventSourceARN"]) == ("TriggerEventTest", repo_arn), (
        f"expected a TriggerEventTest record from this repository, got {record!r}"
    )
    assert record["customData"] == head_trigger["customData"], (
        f"expected customData {head_trigger['customData']!r}, got {record.get('customData')!r}"
    )
    references = record["codecommit"]["references"]
    assert [(r.get("ref"), r.get("commit")) for r in references] == [("refs/heads/main", head)], (
        f"expected the test record to name refs/heads/main at the commit just written "
        f"({head!r}), got {references!r}"
    )

    # A test publishes but configures nothing: the repository still holds no trigger.
    stored = cc.get_repository_triggers(repositoryName=repo)["triggers"]
    assert stored == [], f"expected TestRepositoryTriggers to store no trigger, got {stored!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
