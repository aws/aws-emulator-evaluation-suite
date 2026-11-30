"""test-repository-triggers-to-a-topic-whose-key-excludes-codecommit-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "test-repository-triggers-to-a-topic-whose-key-excludes-codecommit-rejected"
GROUP = "eventing"
SERVICES = ["codecommit", "kms", "sns", "sqs"]

_TAG = "trigger-topic-key"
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


def _key(ctx, kms, grant_codecommit: bool) -> str:
    """A symmetric key; its policy admits the account and, optionally, CodeCommit."""
    statements = [{"Sid": "Account", "Effect": "Allow",
                   "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                   "Action": "kms:*", "Resource": "*"}]
    if grant_codecommit:
        statements.append({"Sid": "CodeCommitPublish", "Effect": "Allow",
                           "Principal": {"Service": "codecommit.amazonaws.com"},
                           "Action": ["kms:GenerateDataKey*", "kms:Decrypt"], "Resource": "*"})
    key_id = kms.create_key(Description=f"sim2real {CHECK}",
                            Policy=json.dumps({"Version": "2012-10-17", "Statement": statements}),
                            Tags=[{"TagKey": "sim2real", "TagValue": _TAG}])["KeyMetadata"]["KeyId"]
    ctx.on_cleanup(_teardown(
        lambda: kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7),
        "NotFoundException"))
    return key_id


def _delete_topic(sns, topic_arn: str) -> None:
    """Delete the topic and wait until SNS no longer finds it, before its key is retired."""
    sns.delete_topic(TopicArn=topic_arn)
    for _ in range(15):
        try:
            sns.get_topic_attributes(TopicArn=topic_arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFound":
                return
            raise
        time.sleep(2)
    raise AssertionError("the topic was still readable 30 s after DeleteTopic")


def _encrypted_pair(ctx, sns, sqs, key_id: str, label: str) -> tuple[str, str]:
    """A topic encrypted with ``key_id`` delivering to its own queue: (topic_arn, queue_url)."""
    topic_arn = sns.create_topic(Name=ctx.unique_name(f"sim2real-xsvc-{label}t-"),
                                 Attributes={"KmsMasterKeyId": key_id},
                                 Tags=[{"Key": "sim2real", "Value": _TAG}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: _delete_topic(sns, topic_arn), "NotFound"))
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


@tags("axis:rejection", "cap:c7", "concern:eventing", "concern:negative-classes", "plane:data",
      "dp:api")
def run(ctx) -> None:
    """A trigger whose topic is encrypted with a key CodeCommit may not use is reported failed and
    delivers nothing, while a twin topic whose key grants CodeCommit delivers its record.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/sns-key-management.html
    Reference: https://docs.aws.amazon.com/codecommit/latest/APIReference/API_TestRepositoryTriggers.html
    """
    cc = ctx.client("codecommit")
    kms = ctx.client("kms")
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    granted_key = _key(ctx, kms, grant_codecommit=True)
    excluded_key = _key(ctx, kms, grant_codecommit=False)
    granted_topic, granted_queue = _encrypted_pair(ctx, sns, sqs, granted_key, "trg")
    excluded_topic, excluded_queue = _encrypted_pair(ctx, sns, sqs, excluded_key, "trx")
    stored_key = sns.get_topic_attributes(TopicArn=excluded_topic)["Attributes"].get(
        "KmsMasterKeyId")
    assert stored_key == excluded_key, (
        f"expected the topic to report its key id {excluded_key!r}, got {stored_key!r}"
    )

    repo = ctx.unique_name("sim2real-xsvc-trr-")
    cc.create_repository(repositoryName=repo, tags={"sim2real": _TAG})
    ctx.on_cleanup(lambda: cc.delete_repository(repositoryName=repo))

    granted = {"name": ctx.unique_name("sim2real-xsvc-gra-"), "destinationArn": granted_topic,
               "branches": [], "events": ["all"]}
    excluded = {"name": ctx.unique_name("sim2real-xsvc-exc-"), "destinationArn": excluded_topic,
                "branches": [], "events": ["all"]}
    tested = cc.test_repository_triggers(repositoryName=repo, triggers=[granted, excluded])
    assert tested["successfulExecutions"] == [granted["name"]], (
        f"expected only the trigger whose key grants CodeCommit to succeed, got "
        f"{tested['successfulExecutions']!r} (failed: {tested['failedExecutions']!r})"
    )
    failures = [(f.get("trigger"), f.get("failureMessage")) for f in tested["failedExecutions"]]
    assert failures == [(excluded["name"], _NO_ACCESS)], (
        f"expected the excluded-key trigger to fail with its message, got {failures!r}"
    )

    latency, names = _latency(lambda: _trigger_names(sqs, granted_queue))
    assert names == [granted["name"]], f"expected one record from the granted topic, got {names!r}"
    leaked = _absent_for(lambda: _trigger_names(sqs, excluded_queue), latency)
    assert leaked == [], f"expected nothing behind the excluded-key topic, got {leaked!r}"
    waiting = sqs.get_queue_attributes(
        QueueUrl=excluded_queue, AttributeNames=["ApproximateNumberOfMessages"],
    )["Attributes"]["ApproximateNumberOfMessages"]
    assert waiting == "0", (
        f"expected the queue behind the excluded-key topic to hold no message, got {waiting!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
