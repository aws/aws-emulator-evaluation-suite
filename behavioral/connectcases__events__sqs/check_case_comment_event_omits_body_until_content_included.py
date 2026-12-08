"""case-comment-event-omits-body-until-content-included."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "case-comment-event-omits-body-until-content-included"
GROUP = "event-stream"
SERVICES = ["connectcases", "events", "sqs"]

_ROUNDS = 5
_ROUND_S = 70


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


def _limit(ctx, seconds):
    left = ctx.time_left()
    return seconds if left is None else max(0.0, min(seconds, left - 90))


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
    """A comment's RELATED_ITEM.CREATED event names the item but carries no comment body while the
    event configuration leaves related-item content out, and carries it once content is included.

    Reference: https://docs.aws.amazon.com/connect/latest/adminguide/case-event-streams-sample.html
    Reference: https://docs.aws.amazon.com/cases/latest/APIReference/API_PutCaseEventConfiguration.html
    """
    cc = ctx.client("connectcases")
    eb = ctx.client("events")
    sqs = ctx.client("sqs")

    made = cc.create_domain(name=ctx.unique_name("sim2real-xsvc-icdom-"))
    domain_id, domain_arn = made["domainId"], made["domainArn"]
    ctx.on_cleanup(
        _teardown(lambda: cc.delete_domain(domainId=domain_id), "ResourceNotFoundException")
    )
    stop = time.monotonic() + _limit(ctx, 180)
    status = cc.get_domain(domainId=domain_id)["domainStatus"]
    while status != "Active" and time.monotonic() < stop:
        time.sleep(2)
        status = cc.get_domain(domainId=domain_id)["domainStatus"]
    assert status == "Active", f"domain status {status!r}, expected Active"

    template_id = cc.create_template(
        domainId=domain_id, name=ctx.unique_name("sim2real-xsvc-ictpl-"), status="Active"
    )["templateId"]
    ctx.on_cleanup(
        _teardown(
            lambda: cc.delete_template(domainId=domain_id, templateId=template_id),
            "ResourceNotFoundException",
        )
    )
    cc.put_case_event_configuration(
        domainId=domain_id,
        eventBridge={"enabled": True, "includedData": {"relatedItemData": {"includeContent": False}}},
    )

    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-icq-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(
        _teardown(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue")
    )
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]
    rule = ctx.unique_name("sim2real-xsvc-icrule-")
    rule_arn = eb.put_rule(
        Name=rule,
        EventPattern=json.dumps(
            {
                "source": ["aws.cases"],
                "resources": [domain_arn],
                "detail": {"eventType": ["RELATED_ITEM.CREATED"]},
            }
        ),
        State="ENABLED",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: eb.delete_rule(Name=rule), "ResourceNotFoundException"))
    statement = {
        "Effect": "Allow",
        "Principal": {"Service": "events.amazonaws.com"},
        "Action": "sqs:SendMessage",
        "Resource": queue_arn,
        "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
    }
    sqs.set_queue_attributes(
        QueueUrl=url, Attributes={"Policy": json.dumps({"Version": "2012-10-17", "Statement": [statement]})}
    )
    added = eb.put_targets(Rule=rule, Targets=[{"Id": "items", "Arn": queue_arn}])
    assert added["FailedEntryCount"] == 0, f"target not added: {added['FailedEntries']!r}"
    ctx.on_cleanup(
        _teardown(lambda: eb.remove_targets(Rule=rule, Ids=["items"]), "ResourceNotFoundException")
    )

    case_id = cc.create_case(
        domainId=domain_id,
        templateId=template_id,
        fields=[{"id": "title", "value": {"stringValue": ctx.unique_name("dead battery ")}}],
    )["caseId"]
    ctx.on_cleanup(
        _teardown(lambda: cc.delete_case(domainId=domain_id, caseId=case_id), "ResourceNotFoundException")
    )

    inbox = []

    def note(text):
        return cc.create_related_item(
            domainId=domain_id,
            caseId=case_id,
            type="Comment",
            content={"comment": {"body": text, "contentType": "Text/Plain"}},
        )["relatedItemId"]

    def event_for(item_id, seconds, want=lambda e: True):
        end = time.monotonic() + _limit(ctx, seconds)
        while time.monotonic() < end:
            batch = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=4)
            for msg in batch.get("Messages", []):
                inbox.append(json.loads(msg["Body"]))
                sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
            for e in inbox:
                if e["detail"]["relatedItem"]["relatedItemId"] == item_id and want(e):
                    return e
        return None

    # Delivery through a new rule and a just-enabled stream starts eventually, so comments are added
    # one at a time until one comment's event arrives.
    bare = None
    for n in range(_ROUNDS):
        item_id = note(ctx.unique_name(f"first note {n} "))
        bare = event_for(item_id, _ROUND_S)
        if bare is not None:
            break
    assert bare is not None, f"no RELATED_ITEM.CREATED event reached the queue; received {inbox!r}"
    bare_item = bare["detail"]["relatedItem"]
    assert bare_item["caseId"] == case_id, f"relatedItem.caseId {bare_item['caseId']!r}, expected {case_id!r}"
    assert "comment" not in bare_item, (
        f"with related-item content left out the event still carries {bare_item.get('comment')!r}"
    )

    cc.put_case_event_configuration(
        domainId=domain_id,
        eventBridge={"enabled": True, "includedData": {"relatedItemData": {"includeContent": True}}},
    )
    shown = cc.get_case_event_configuration(domainId=domain_id)["eventBridge"]
    assert shown["includedData"]["relatedItemData"] == {"includeContent": True}, (
        f"event configuration reads back {shown!r}"
    )

    # The configuration change also takes effect eventually: comment until an event carries a body.
    full, text = None, None
    for n in range(_ROUNDS):
        text = ctx.unique_name(f"second note {n} ")
        full = event_for(note(text), _ROUND_S, want=lambda e: "comment" in e["detail"]["relatedItem"])
        if full is not None:
            break
    assert full is not None, f"no event carried a comment body after content was included; got {inbox!r}"
    assert full["detail"]["relatedItem"]["comment"]["body"] == text, (
        f"event comment {full['detail']['relatedItem']['comment']!r}, expected body {text!r}"
    )
    bodies = [e["detail"]["relatedItem"].get("comment") for e in inbox if e is not full and "comment" in e["detail"]["relatedItem"]]
    assert all(b["body"].startswith("second note ") for b in bodies), (
        f"a comment added while content was left out arrived with its body: {bodies!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
