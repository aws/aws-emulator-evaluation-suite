"""case-comment-event-carries-comment-body-to-queue."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "case-comment-event-carries-comment-body-to-queue"
GROUP = "event-stream"
SERVICES = ["connectcases", "events", "sqs"]

_COMMENT_TRIES = 5
_TRY_WAIT_S = 70


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _capped(ctx, seconds):
    left = ctx.time_left()
    return seconds if left is None else max(0.0, min(seconds, left - 90))


def _ready_domain(ctx, cc):
    """Create a Cases domain and wait until it is Active; returns (id, arn)."""
    out = cc.create_domain(name=ctx.unique_name("sim2real-xsvc-cmdom-"))
    domain_id = out["domainId"]
    ctx.on_cleanup(
        _teardown(lambda: cc.delete_domain(domainId=domain_id), "ResourceNotFoundException")
    )
    stop = time.monotonic() + _capped(ctx, 180)
    status = cc.get_domain(domainId=domain_id)["domainStatus"]
    while status != "Active" and time.monotonic() < stop:
        time.sleep(2)
        status = cc.get_domain(domainId=domain_id)["domainStatus"]
    assert status == "Active", f"domain status {status!r}, expected Active"
    return domain_id, out["domainArn"]


def _take(sqs, url):
    """Events from one long-poll batch, each message deleted after parsing."""
    reply = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=4)
    out = []
    for msg in reply.get("Messages", []):
        out.append(json.loads(msg["Body"]))
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return out


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:data-plane",
    "concern:eventing",
    "concern:representation",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """With related-item content included, adding a comment to a case publishes RELATED_ITEM.CREATED,
    routed by an eventType rule to a queue, naming the comment item and carrying its body.

    Reference: https://docs.aws.amazon.com/connect/latest/adminguide/case-event-streams-sample.html
    """
    cc = ctx.client("connectcases")
    eb = ctx.client("events")
    sqs = ctx.client("sqs")

    domain_id, domain_arn = _ready_domain(ctx, cc)
    template_id = cc.create_template(
        domainId=domain_id, name=ctx.unique_name("sim2real-xsvc-cmtpl-"), status="Active"
    )["templateId"]
    ctx.on_cleanup(
        _teardown(
            lambda: cc.delete_template(domainId=domain_id, templateId=template_id),
            "ResourceNotFoundException",
        )
    )
    cc.put_case_event_configuration(
        domainId=domain_id,
        eventBridge={"enabled": True, "includedData": {"relatedItemData": {"includeContent": True}}},
    )

    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-cmq-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(
        _teardown(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue")
    )
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]

    rule = ctx.unique_name("sim2real-xsvc-cmrule-")
    rule_arn = eb.put_rule(
        Name=rule,
        EventPattern=json.dumps(
            {
                "source": ["aws.cases"],
                "detail-type": ["Amazon Connect Cases Change"],
                "resources": [domain_arn],
                "detail": {"eventType": ["RELATED_ITEM.CREATED"]},
            }
        ),
        State="ENABLED",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: eb.delete_rule(Name=rule), "ResourceNotFoundException"))
    sqs.set_queue_attributes(
        QueueUrl=url,
        Attributes={
            "Policy": json.dumps(
                {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Sid": "CommentEvents",
                            "Effect": "Allow",
                            "Principal": {"Service": "events.amazonaws.com"},
                            "Action": "sqs:SendMessage",
                            "Resource": queue_arn,
                            "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
                        }
                    ],
                }
            )
        },
    )
    put = eb.put_targets(Rule=rule, Targets=[{"Id": "comments", "Arn": queue_arn}])
    assert put["FailedEntryCount"] == 0, f"target not added: {put['FailedEntries']!r}"
    ctx.on_cleanup(
        _teardown(lambda: eb.remove_targets(Rule=rule, Ids=["comments"]), "ResourceNotFoundException")
    )

    case = cc.create_case(
        domainId=domain_id,
        templateId=template_id,
        fields=[{"id": "title", "value": {"stringValue": ctx.unique_name("cracked screen ")}}],
    )
    case_id = case["caseId"]
    ctx.on_cleanup(
        _teardown(lambda: cc.delete_case(domainId=domain_id, caseId=case_id), "ResourceNotFoundException")
    )

    comments = {}
    events = []

    def comment_and_wait(text, seconds):
        item = cc.create_related_item(
            domainId=domain_id,
            caseId=case_id,
            type="Comment",
            content={"comment": {"body": text, "contentType": "Text/Plain"}},
        )
        comments[item["relatedItemId"]] = (text, item["relatedItemArn"])
        stop = time.monotonic() + _capped(ctx, seconds)
        while time.monotonic() < stop:
            events.extend(_take(sqs, url))
            hits = [e for e in events if e["detail"]["relatedItem"]["relatedItemId"] == item["relatedItemId"]]
            if hits:
                return hits[0]
        return None

    # A new rule and a just-enabled stream deliver eventually: comment until one comment's event
    # arrives, then grade the event of one more comment added once delivery is live.
    warm = None
    for n in range(_COMMENT_TRIES):
        warm = comment_and_wait(ctx.unique_name(f"warm-up note {n} "), _TRY_WAIT_S)
        if warm is not None:
            break
    assert warm is not None, f"no RELATED_ITEM.CREATED event reached the queue; received {events!r}"

    body = ctx.unique_name("refund issued for order ")
    event = comment_and_wait(body, 120)
    assert event is not None, f"the comment {body!r} produced no queued event; received {events!r}"
    item_id = event["detail"]["relatedItem"]["relatedItemId"]
    item_arn = comments[item_id][1]

    # The related-item search index converges after the write, so it is polled.
    stop = time.monotonic() + _capped(ctx, 60)
    stored = {}
    while stored.get(item_id) != body and time.monotonic() < stop:
        listed = cc.search_related_items(domainId=domain_id, caseId=case_id, filters=[{"comment": {}}])
        stored = {r["relatedItemId"]: r["content"]["comment"]["body"] for r in listed["relatedItems"]}
        if stored.get(item_id) != body:
            time.sleep(2)
    assert stored.get(item_id) == body, f"SearchRelatedItems holds {stored.get(item_id)!r} for the comment"

    kinds = sorted({e["detail"]["eventType"] for e in events})
    assert kinds == ["RELATED_ITEM.CREATED"], f"the eventType rule let through {kinds!r}"
    assert event["source"] == "aws.cases", f"source {event['source']!r}"
    assert sorted(event["resources"]) == sorted([domain_arn, item_arn]), (
        f"resources {event['resources']!r} are not the domain and the comment's ARN"
    )
    related = event["detail"]["relatedItem"]
    # The event names the type in lower case, unlike the Comment type CreateRelatedItem takes.
    assert related["relatedItemType"] == "comment", f"relatedItemType {related['relatedItemType']!r}"
    assert related["caseId"] == case_id, f"relatedItem.caseId {related['caseId']!r}, expected {case_id!r}"
    assert related["comment"]["body"] == body, (
        f"event comment {related.get('comment')!r}, expected body {body!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
