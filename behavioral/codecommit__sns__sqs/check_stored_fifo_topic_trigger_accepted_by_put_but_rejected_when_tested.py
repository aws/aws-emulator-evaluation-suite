"""stored-fifo-topic-trigger-accepted-by-put-but-rejected-when-tested."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stored-fifo-topic-trigger-accepted-by-put-but-rejected-when-tested"
GROUP = "eventing"
SERVICES = ["codecommit", "sns", "sqs"]

_LABEL = "trigger-fifo-stored"
_WAIT_S = 120.0
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_NOT_STANDARD = (
    "The SNS topic type is not valid. Amazon SNS FIFO (first in, first out) topics are not "
    "supported for CodeCommit triggers. Either choose an SNS topic that has its type set to "
    "Standard, or configure an Amazon EventBridge rule for CodeCommit events that has the SNS "
    "FIFO topic configured as its target."
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; it returns quietly only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _shaped(value, pattern: str, what: str) -> str:
    """``value`` once it fully matches ``pattern``, the form AWS documents for ``what``."""
    assert isinstance(value, str) and re.fullmatch(pattern, value), (
        f"{what} should match {pattern!r}, got {value!r}"
    )
    return value


def _arn(ctx, service: str) -> str:
    """The escaped ARN prefix of ``service`` in this run's Region and account."""
    return rf"arn:[^:]+:{service}:{re.escape(ctx.region)}:{ctx.account}"


def _wired_queue(ctx, sqs, sns, topic_arn: str, name: str, fifo: bool) -> str:
    """A queue subscribed to ``topic_arn`` with raw delivery, writable only by that topic."""
    url = sqs.create_queue(QueueName=name, Attributes={"FifoQueue": "true"} if fifo else {},
                           tags={"sim2real": _LABEL})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    _shaped(url, rf"https?://[^/]+/{ctx.account}/{re.escape(name)}", "the queue URL")
    arn = _shaped(
        sqs.get_queue_attributes(QueueUrl=url,
                                 AttributeNames=["QueueArn"])["Attributes"]["QueueArn"],
        rf"{_arn(ctx, 'sqs')}:{re.escape(name)}", "the queue ARN")
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}}}],
    })})
    sub = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=arn,
                        Attributes={"RawMessageDelivery": "true"},
                        ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=sub), "NotFound"))
    _shaped(sub, rf"{re.escape(topic_arn)}:{_UUID}", "the subscription ARN")
    return url


def _bodies(sqs, url: str) -> list:
    """Raw message bodies received now, parsed; each received message is deleted."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                              WaitTimeSeconds=2).get("Messages") or []
    for message in got:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=message["ReceiptHandle"])
    return [json.loads(m["Body"]) for m in got]


def _first(observe):
    """(seconds, result) once ``observe()`` returns something; raises after ``_WAIT_S``."""
    start = time.monotonic()
    while True:
        result = observe()
        if result:
            return time.monotonic() - start, result
        assert time.monotonic() - start < _WAIT_S, f"nothing arrived within {_WAIT_S}s"


def _quiet(observe, latency_s: float) -> list:
    """Everything ``observe()`` yields over ``max(10 s, 3 * latency_s)``."""
    end = time.monotonic() + max(10.0, 3 * latency_s)
    collected: list = []
    while time.monotonic() < end:
        collected.extend(observe())
    return collected


@tags("axis:rejection", "cap:c1", "concern:eventing", "concern:negative-classes",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """PutRepositoryTriggers stores a trigger naming a FIFO topic as given, but testing that
    stored configuration reports it failed and publishes nothing to the FIFO topic, while the
    standard-topic trigger stored beside it delivers; once replaced, the stored set tests clean.

    Reference: https://docs.aws.amazon.com/codecommit/latest/userguide/how-to-notify-sns.html
    """
    cc = ctx.client("codecommit")
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    plain_name = ctx.unique_name("sim2real-xsvc-fsp-")
    plain_topic = sns.create_topic(Name=plain_name,
                                   Tags=[{"Key": "sim2real", "Value": _LABEL}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=plain_topic), "NotFound"))
    _shaped(plain_topic, rf"{_arn(ctx, 'sns')}:{re.escape(plain_name)}",
            "the standard topic ARN")
    fifo_name = ctx.unique_name("sim2real-xsvc-fsf-") + ".fifo"
    fifo_topic = sns.create_topic(Name=fifo_name,
                                  Attributes={"FifoTopic": "true",
                                              "ContentBasedDeduplication": "true"},
                                  Tags=[{"Key": "sim2real", "Value": _LABEL}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=fifo_topic), "NotFound"))
    _shaped(fifo_topic, rf"{_arn(ctx, 'sns')}:{re.escape(fifo_name)}", "the FIFO topic ARN")
    plain_url = _wired_queue(ctx, sqs, sns, plain_topic,
                             ctx.unique_name("sim2real-xsvc-fspq-"), fifo=False)
    fifo_url = _wired_queue(ctx, sqs, sns, fifo_topic,
                            ctx.unique_name("sim2real-xsvc-fsfq-") + ".fifo", fifo=True)

    # The FIFO topic does deliver to its queue when published to with a message group.
    sns.publish(TopicArn=fifo_topic, Message=json.dumps({"path": "fifo-open"}),
                MessageGroupId="trigger-check")
    _l, arrived = _first(lambda: _bodies(sqs, fifo_url))
    assert arrived == [{"path": "fifo-open"}], (
        f"the direct FIFO publish should arrive alone, got {arrived!r}"
    )

    repo = ctx.unique_name("sim2real-xsvc-fsr-")
    repo_arn = cc.create_repository(repositoryName=repo,
                                    tags={"sim2real": _LABEL})["repositoryMetadata"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: cc.delete_repository(repositoryName=repo),
                             "RepositoryDoesNotExistException"))
    _shaped(repo_arn, rf"{_arn(ctx, 'codecommit')}:{re.escape(repo)}", "the repository ARN")

    plain = {"name": ctx.unique_name("sim2real-xsvc-fsps-"), "destinationArn": plain_topic,
             "customData": "kind=standard", "branches": [], "events": ["all"]}
    fifo = {"name": ctx.unique_name("sim2real-xsvc-fsfs-"), "destinationArn": fifo_topic,
            "customData": "kind=fifo", "branches": [], "events": ["all"]}
    config_id = cc.put_repository_triggers(repositoryName=repo,
                                           triggers=[plain, fifo])["configurationId"]
    ctx.on_cleanup(_teardown(lambda: cc.put_repository_triggers(repositoryName=repo,
                                                                triggers=[]),
                             "RepositoryDoesNotExistException"))
    _shaped(config_id, r"\S+", "the trigger configuration id")
    stored = cc.get_repository_triggers(repositoryName=repo)
    by_name = {t["name"]: t["destinationArn"] for t in stored["triggers"]}
    assert by_name == {plain["name"]: plain_topic, fifo["name"]: fifo_topic}, (
        f"PutRepositoryTriggers should store both triggers with their topics, got {by_name!r}"
    )

    tested = cc.test_repository_triggers(repositoryName=repo, triggers=stored["triggers"])
    assert tested["successfulExecutions"] == [plain["name"]], (
        f"only the standard-topic trigger should run, got successful "
        f"{tested['successfulExecutions']!r}, failed {tested['failedExecutions']!r}"
    )
    failed = [(f.get("trigger"), f.get("failureMessage")) for f in tested["failedExecutions"]]
    assert failed == [(fifo["name"], _NOT_STANDARD)], (
        f"the FIFO-topic trigger should fail with the topic-type message, got {failed!r}"
    )

    latency, delivered = _first(lambda: _bodies(sqs, plain_url))
    records = [r for body in delivered for r in body["Records"]]
    assert [(r["eventTriggerName"], r["eventSourceARN"], r.get("customData")) for r in records] \
        == [(plain["name"], repo_arn, plain["customData"])], (
        f"the standard topic should carry one test record of its trigger, got {records!r}"
    )
    leaked = _quiet(lambda: _bodies(sqs, fifo_url), latency)
    assert leaked == [], f"the failed FIFO-topic trigger still reached its queue: {leaked!r}"
    held = sqs.get_queue_attributes(
        QueueUrl=fifo_url, AttributeNames=["ApproximateNumberOfMessages"],
    )["Attributes"]["ApproximateNumberOfMessages"]
    assert held == "0", f"the FIFO queue should hold no message, it reports {held!r}"
    after_test = cc.get_repository_triggers(repositoryName=repo)["configurationId"]
    assert after_test == config_id, (
        f"testing should leave the stored configuration {config_id!r}, it is now {after_test!r}"
    )

    # Replacing the set with the standard-topic trigger alone makes the stored set test clean.
    cc.put_repository_triggers(repositoryName=repo, triggers=[plain])
    replaced = cc.get_repository_triggers(repositoryName=repo)["triggers"]
    assert [t["name"] for t in replaced] == [plain["name"]], (
        f"the replacement should store only the standard-topic trigger, got {replaced!r}"
    )
    retested = cc.test_repository_triggers(repositoryName=repo, triggers=replaced)
    assert (retested["successfulExecutions"], retested["failedExecutions"]) == (
        [plain["name"]], []), (
        f"the replaced set should test clean, got successful "
        f"{retested['successfulExecutions']!r}, failed {retested['failedExecutions']!r}"
    )
    _l, again = _first(lambda: _bodies(sqs, plain_url))
    names = {r["eventTriggerName"] for body in again for r in body["Records"]}
    assert names == {plain["name"]}, (
        f"the clean test should deliver its trigger's record, got triggers {names!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
