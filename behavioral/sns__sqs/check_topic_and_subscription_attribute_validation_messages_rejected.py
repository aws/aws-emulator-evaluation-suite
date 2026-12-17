"""topic-and-subscription-attribute-validation-messages-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "topic-and-subscription-attribute-validation-messages-rejected"
GROUP = "attribute-validation"
SERVICES = ["sns", "sqs"]

_GONE_QUEUE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on anything but the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn):
    """``(code, message)`` of the refusal ``fn`` raises; an acceptance raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected InvalidParameter, but the call was accepted: {result!r}")


def _policy(topic_arn: str, account: str, *sids):
    """A topic policy with one Publish grant to the owner per entry; None leaves the Sid out."""
    statements = []
    for sid in sids:
        st = {"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
              "Action": "SNS:Publish", "Resource": topic_arn}
        if sid is not None:
            st["Sid"] = sid
        statements.append(st)
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


def _delete_archived_topic(sns, arn: str) -> None:
    """A topic with an ArchivePolicy cannot be deleted; an empty policy turns archiving off first."""
    sns.set_topic_attributes(TopicArn=arn, AttributeName="ArchivePolicy", AttributeValue="{}")
    sns.delete_topic(TopicArn=arn)


def _assert_no_topic(sns, arn: str, what: str) -> None:
    got = _refused(lambda: sns.get_topic_attributes(TopicArn=arn))
    assert got == ("NotFound", "Topic does not exist"), (
        f"after the refused {what} the topic should not exist; GetTopicAttributes gave {got!r}"
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """SNS refuses duplicate or missing statement ids, a bare topic name as TopicArn, a 101-char
    DisplayName, SignatureVersion 3, a 366-day archive and a topic as dead-letter target with
    InvalidParameter and exact reasons, while each legal neighbour is accepted and nothing changes.
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    labels = [{"Key": "sim2real", "Value": CHECK}]
    account = ctx.client("sts").get_caller_identity()["Account"]
    base = ctx.unique_name("sim2real-tav-")

    topic = sns.create_topic(Name=base, Tags=labels)["TopicArn"]
    ctx.on_cleanup(_teardown(lambda a=topic: sns.delete_topic(TopicArn=a), "NotFound"))
    assert topic == f"arn:aws:sns:{ctx.region}:{account}:{base}", f"unexpected TopicArn {topic!r}"

    # Policy: two statements with distinct ids are accepted; missing or repeated ids are not.
    sns.set_topic_attributes(TopicArn=topic, AttributeName="Policy",
                             AttributeValue=_policy(topic, account, "grant-one", "grant-two"))
    unique_id = ("InvalidParameter", "Invalid parameter: Every policy statement must have a unique ID")
    got = _refused(lambda: sns.set_topic_attributes(
        TopicArn=topic, AttributeName="Policy", AttributeValue=_policy(topic, account, None, None)))
    assert got == unique_id, f"two statements without Sid gave {got!r}"
    got = _refused(lambda: sns.set_topic_attributes(
        TopicArn=topic, AttributeName="Policy",
        AttributeValue=_policy(topic, account, "grant-one", "grant-one")))
    assert got == unique_id, f"two statements with one Sid gave {got!r}"

    # TopicArn: the bare topic name is refused, the same update through the ARN is accepted.
    got = _refused(lambda: sns.set_topic_attributes(
        TopicArn=base, AttributeName="DisplayName", AttributeValue="by-name"))
    assert got == ("InvalidParameter",
                   "Invalid parameter: TopicArn Reason: An ARN must have at least 6 elements, not 1"), (
        f"SetTopicAttributes with a bare topic name gave {got!r}"
    )
    sns.set_topic_attributes(TopicArn=topic, AttributeName="DisplayName", AttributeValue="by-arn")
    attrs = sns.get_topic_attributes(TopicArn=topic)["Attributes"]
    assert attrs.get("DisplayName") == "by-arn", f"DisplayName read back {attrs.get('DisplayName')!r}"
    sids = sorted(s.get("Sid") for s in json.loads(attrs["Policy"])["Statement"])
    assert sids == ["grant-one", "grant-two"], f"refused policies changed the stored one: {sids!r}"

    # CreateTopic: DisplayName of 100 characters and SignatureVersion 2 are accepted together.
    ok_name = base + "-ok"
    ok = sns.create_topic(Name=ok_name, Tags=labels,
                          Attributes={"DisplayName": "d" * 100, "SignatureVersion": "2"})["TopicArn"]
    ctx.on_cleanup(_teardown(lambda a=ok: sns.delete_topic(TopicArn=a), "NotFound"))
    assert ok == f"arn:aws:sns:{ctx.region}:{account}:{ok_name}", f"unexpected TopicArn {ok!r}"
    ok_attrs = sns.get_topic_attributes(TopicArn=ok)["Attributes"]
    assert (ok_attrs.get("DisplayName"), ok_attrs.get("SignatureVersion")) == ("d" * 100, "2"), (
        f"control topic read back {ok_attrs.get('DisplayName')!r} / {ok_attrs.get('SignatureVersion')!r}"
    )

    long_name = base + "-dn"
    ctx.on_cleanup(_teardown(
        lambda: sns.delete_topic(TopicArn=f"arn:aws:sns:{ctx.region}:{account}:{long_name}"),
        "NotFound"))
    got = _refused(lambda: sns.create_topic(
        Name=long_name, Tags=labels, Attributes={"DisplayName": "d" * 101, "SignatureVersion": "2"}))
    assert got == ("InvalidParameter", "Invalid parameter: Attributes Reason: DisplayName"), (
        f"a 101-character DisplayName gave {got!r}"
    )
    _assert_no_topic(sns, f"arn:aws:sns:{ctx.region}:{account}:{long_name}", "DisplayName")

    sig_name = base + "-sv"
    ctx.on_cleanup(_teardown(
        lambda: sns.delete_topic(TopicArn=f"arn:aws:sns:{ctx.region}:{account}:{sig_name}"),
        "NotFound"))
    got = _refused(lambda: sns.create_topic(
        Name=sig_name, Tags=labels, Attributes={"DisplayName": "d" * 100, "SignatureVersion": "3"}))
    assert got == ("InvalidParameter", "Invalid parameter: Attributes Reason: SignatureVersion: "
                   "Invalid value '[3]'. Must be 1 or 2."), f"SignatureVersion 3 gave {got!r}"
    _assert_no_topic(sns, f"arn:aws:sns:{ctx.region}:{account}:{sig_name}", "SignatureVersion")

    # FIFO ArchivePolicy: 365 days is accepted, 366 is refused.
    fifo_name = base + "-k.fifo"
    fifo = sns.create_topic(Name=fifo_name, Tags=labels, Attributes={
        "FifoTopic": "true", "ArchivePolicy": json.dumps({"MessageRetentionPeriod": 365})})["TopicArn"]
    ctx.on_cleanup(_teardown(lambda a=fifo: _delete_archived_topic(sns, a), "NotFound"))
    assert fifo == f"arn:aws:sns:{ctx.region}:{account}:{fifo_name}", f"unexpected TopicArn {fifo!r}"
    archive = json.loads(sns.get_topic_attributes(TopicArn=fifo)["Attributes"]["ArchivePolicy"])
    assert int(archive.get("MessageRetentionPeriod")) == 365, f"ArchivePolicy read back {archive!r}"

    over_name = base + "-x.fifo"
    ctx.on_cleanup(_teardown(
        lambda: sns.delete_topic(TopicArn=f"arn:aws:sns:{ctx.region}:{account}:{over_name}"),
        "NotFound"))
    got = _refused(lambda: sns.create_topic(Name=over_name, Tags=labels, Attributes={
        "FifoTopic": "true", "ArchivePolicy": json.dumps({"MessageRetentionPeriod": 366})}))
    assert got == ("InvalidParameter", "Invalid parameter: Attributes Reason: ArchivePolicy: "
                   "MessageRetentionPeriod value is invalid"), f"a 366-day ArchivePolicy gave {got!r}"
    _assert_no_topic(sns, f"arn:aws:sns:{ctx.region}:{account}:{over_name}", "ArchivePolicy")

    # Subscribe RedrivePolicy: a topic as dead-letter target is refused, a queue is accepted.
    queue_url = sqs.create_queue(QueueName=base + "-q", tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=queue_url: sqs.delete_queue(QueueUrl=u), *_GONE_QUEUE))
    dlq_url = sqs.create_queue(QueueName=base + "-dlq", tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=dlq_url: sqs.delete_queue(QueueUrl=u), *_GONE_QUEUE))
    queue_arn = f"arn:aws:sqs:{ctx.region}:{account}:{base}-q"
    dlq_arn = f"arn:aws:sqs:{ctx.region}:{account}:{base}-dlq"
    read_arn = sqs.get_queue_attributes(QueueUrl=dlq_url, AttributeNames=["QueueArn"])
    assert read_arn["Attributes"]["QueueArn"] == dlq_arn, f"dead-letter queue ARN {read_arn!r}"

    got = _refused(lambda: sns.subscribe(
        TopicArn=topic, Protocol="sqs", Endpoint=queue_arn, ReturnSubscriptionArn=True,
        Attributes={"RedrivePolicy": json.dumps({"deadLetterTargetArn": topic})}))
    assert got == ("InvalidParameter", "Invalid parameter: Attributes Reason: RedrivePolicy: "
                   "deadLetterTargetArn must be a SQS queue"), f"a topic as DLQ target gave {got!r}"
    pages = sns.get_paginator("list_subscriptions_by_topic").paginate(TopicArn=topic)
    subs = [s for p in pages for s in p["Subscriptions"]]
    assert subs == [], f"the refused Subscribe left subscriptions: {subs!r}"

    sub = sns.subscribe(
        TopicArn=topic, Protocol="sqs", Endpoint=queue_arn, ReturnSubscriptionArn=True,
        Attributes={"RedrivePolicy": json.dumps({"deadLetterTargetArn": dlq_arn})})["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda a=sub: sns.unsubscribe(SubscriptionArn=a), "NotFound"))
    assert sub.startswith(topic + ":") and len(sub) == len(topic) + 37, f"SubscriptionArn {sub!r}"
    redrive = sns.get_subscription_attributes(SubscriptionArn=sub)["Attributes"].get("RedrivePolicy")
    assert json.loads(redrive or "{}") == {"deadLetterTargetArn": dlq_arn}, (
        f"subscription RedrivePolicy read back {redrive!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
