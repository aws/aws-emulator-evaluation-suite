"""publish-batch-malformed-group-id-on-a-standard-topic-fails-only-its-entry."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "publish-batch-malformed-group-id-on-a-standard-topic-fails-only-its-entry"
GROUP = "publish-batch-partial-failure"
SERVICES = ["sns"]

_SCOPE = "sns-std-group-entry"
_GROUP_RULE = ("Invalid parameter: The MessageGroupId parameter can only include alphanumeric "
               "and punctuation characters. 1 to 128 in length")
_UUID_FORM = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _deleter(op, *already_gone: str):
    """A cleanup callable: the delete may find the resource gone, any other failure raises."""

    def fire() -> None:
        try:
            op()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in already_gone:
                return
            raise

    return fire


def _queue_on(ctx, sns, sqs, topic_arn: str) -> str:
    """URL of a fresh queue subscribed to ``topic_arn``."""
    qu = sqs.create_queue(QueueName=ctx.unique_name("sim2real-grpq-"),
                          tags={"sim2real": _SCOPE})["QueueUrl"]
    ctx.on_cleanup(_deleter(lambda: sqs.delete_queue(QueueUrl=qu),
                            "AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist"))
    qa = sqs.get_queue_attributes(QueueUrl=qu, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    allow = {"Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
             "Action": "sqs:SendMessage", "Resource": qa,
             "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}}}
    sqs.set_queue_attributes(QueueUrl=qu, Attributes={
        "Policy": json.dumps({"Version": "2012-10-17", "Statement": [allow]})})
    sa = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=qa,
                       ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_deleter(lambda: sns.unsubscribe(SubscriptionArn=sa), "NotFound"))
    return qu


def _read(sqs, qu: str) -> list[dict]:
    """Parsed notifications from one receive, each deleted after reading."""
    batch = sqs.receive_message(QueueUrl=qu, MaxNumberOfMessages=10, WaitTimeSeconds=2).get(
        "Messages", [])
    for b in batch:
        sqs.delete_message(QueueUrl=qu, ReceiptHandle=b["ReceiptHandle"])
    return [json.loads(b["Body"]) for b in batch]


def _unread(sqs, qu: str) -> int:
    """Visible plus in-flight message count, re-read up to ten times until it is zero."""
    attr_names = ["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"]
    for k in range(10):
        a = sqs.get_queue_attributes(QueueUrl=qu, AttributeNames=attr_names)["Attributes"]
        total = sum(int(a[x]) for x in attr_names)
        if total == 0:
            break
        time.sleep(2 + k)
    return total


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """On a standard topic a PublishBatch entry whose MessageGroupId holds a space, or runs to 129
    characters, fails alone in Failed, while siblings with 1- and 128-character group ids deliver.
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    topic_arn = sns.create_topic(Name=ctx.unique_name("sim2real-grpt-"),
                                 Tags=[{"Key": "sim2real", "Value": _SCOPE}])["TopicArn"]
    ctx.on_cleanup(_deleter(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))
    qu = _queue_on(ctx, sns, sqs, topic_arn)

    stem = ctx.unique_name("sim2real-grp-")
    longest = (stem + "-" + "g" * 128)[:128]
    entries = [
        {"Id": "short", "Message": f"{stem} short", "MessageGroupId": "g"},
        {"Id": "spaced", "Message": f"{stem} spaced", "MessageGroupId": "two words"},
        {"Id": "longest", "Message": f"{stem} longest", "MessageGroupId": longest},
        {"Id": "too-long", "Message": f"{stem} too-long", "MessageGroupId": longest + "g"},
    ]
    reply = sns.publish_batch(TopicArn=topic_arn, PublishBatchRequestEntries=entries)
    failed = sorted(reply["Failed"], key=lambda r: r["Id"])
    want = [{"Id": i, "Code": "InvalidParameter", "Message": _GROUP_RULE, "SenderFault": True}
            for i in ("spaced", "too-long")]
    assert failed == want, f"expected Failed rows {want!r}, got {failed!r}"
    ok = {r["Id"]: r["MessageId"] for r in reply["Successful"]}
    assert sorted(ok) == ["longest", "short"], (
        f"expected the 1- and 128-character group ids accepted, got {reply['Successful']!r}"
    )
    misshapen = sorted(i for i, mid in ok.items() if not _UUID_FORM.fullmatch(mid))
    assert misshapen == [], f"accepted entries {misshapen!r} carry a MessageId that is not a UUID"
    assert len(set(ok.values())) == 2, "the two accepted entries share one MessageId"

    # Both accepted entries arriving is the control; the refused two must stay absent after it.
    got: list[dict] = []
    t_start = time.monotonic()
    while not set(ok.values()) <= {g.get("MessageId") for g in got}:
        assert time.monotonic() - t_start < 120, (
            f"accepted entries missing after 120 s; queue held {[g.get('Message') for g in got]!r}"
        )
        got.extend(_read(sqs, qu))
    elapsed = time.monotonic() - t_start
    until = time.monotonic() + max(10.0, 3 * elapsed)
    while time.monotonic() < until:
        got.extend(_read(sqs, qu))
    bodies = sorted({g.get("Message") for g in got})
    assert bodies == [f"{stem} longest", f"{stem} short"], (
        f"only the accepted entries should be delivered; the queue received {bodies!r}"
    )
    # Each receipt was deleted, so a refused entry delivered later would remain in the count.
    total = _unread(sqs, qu)
    assert total == 0, f"the queue still counts {total} messages, expected none"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
