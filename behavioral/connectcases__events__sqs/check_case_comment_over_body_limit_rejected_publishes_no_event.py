"""case-comment-over-body-limit-rejected-publishes-no-event."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "case-comment-over-body-limit-rejected-publishes-no-event"
GROUP = "event-stream"
SERVICES = ["connectcases", "events", "sqs"]

_BODY_MAX = 15000
_MAX_COMMENTS = 6
_WAIT_PER_COMMENT_S = 75
_DELIVERY_BUDGET_S = 540


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; a success raises, quoting the response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the over-limit comment was accepted: {result!r}")


def _domain_status(cc, domain_id: str) -> str:
    deadline = time.monotonic() + 180
    while True:
        status = cc.get_domain(domainId=domain_id)["domainStatus"]
        if status != "CreationInProgress" or time.monotonic() > deadline:
            return status
        time.sleep(2)


def _bounded(ctx, timeout_s):
    """timeout_s, cut to the time the runner has left less 10 s, so the wait fails first."""
    left = ctx.time_left()
    return timeout_s if left is None else max(1.0, min(timeout_s, left - 10.0))


def _receive(sqs, url: str) -> list:
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
    return [json.loads(m["Body"]) for m in got.get("Messages", [])]


def _case_comments(cc, domain_id: str, case_id: str) -> set:
    ids: set = set()
    kwargs = {"domainId": domain_id, "caseId": case_id, "filters": [{"comment": {}}], "maxResults": 25}
    while True:
        page = cc.search_related_items(**kwargs)
        ids.update(i["relatedItemId"] for i in page["relatedItems"])
        if not page.get("nextToken"):
            return ids
        kwargs["nextToken"] = page["nextToken"]


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:data-plane",
    "concern:eventing",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A comment body one character past its 15000-character limit is refused, adds no comment and
    publishes no case event, while a body of exactly 15000 characters is stored and its
    RELATED_ITEM.CREATED event reaches the queue.

    Reference: https://docs.aws.amazon.com/cases/latest/APIReference/API_CommentContent.html
    Reference: https://docs.aws.amazon.com/connect/latest/adminguide/case-event-streams-enable.html
    """
    cc = ctx.client("connectcases")
    events = ctx.client("events")
    sqs = ctx.client("sqs")

    dom = cc.create_domain(name=ctx.unique_name("sim2real-xsvc-lendom-"))
    domain_id, domain_arn = dom["domainId"], dom["domainArn"]
    ctx.on_cleanup(
        _teardown(lambda: cc.delete_domain(domainId=domain_id), "ResourceNotFoundException")
    )
    status = _domain_status(cc, domain_id)
    assert status == "Active", f"the Cases domain reached {status!r} rather than Active"

    template_id = cc.create_template(
        domainId=domain_id, name=ctx.unique_name("sim2real-xsvc-lentpl-"), status="Active"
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
        QueueName=ctx.unique_name("sim2real-xsvc-lenq-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(
        _teardown(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue")
    )
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]

    # Every case event of this domain is routed, so a refused comment that still emitted one
    # would show up here.
    rule = ctx.unique_name("sim2real-xsvc-lenrule-")
    rule_arn = events.put_rule(
        Name=rule,
        EventPattern=json.dumps(
            {
                "source": ["aws.cases"],
                "detail-type": ["Amazon Connect Cases Change"],
                "resources": [domain_arn],
            }
        ),
        State="ENABLED",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule), "ResourceNotFoundException"))
    sqs.set_queue_attributes(
        QueueUrl=url,
        Attributes={
            "Policy": json.dumps(
                {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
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
    put = events.put_targets(Rule=rule, Targets=[{"Id": "case-events", "Arn": queue_arn}])
    assert put["FailedEntryCount"] == 0, f"PutTargets refused entries: {put['FailedEntries']!r}"
    ctx.on_cleanup(
        _teardown(
            lambda: events.remove_targets(Rule=rule, Ids=["case-events"]),
            "ResourceNotFoundException",
        )
    )

    case_id = cc.create_case(
        domainId=domain_id,
        templateId=template_id,
        fields=[{"id": "title", "value": {"stringValue": ctx.unique_name("sim2real-len-case ")}}],
    )["caseId"]
    ctx.on_cleanup(
        _teardown(
            lambda: cc.delete_case(domainId=domain_id, caseId=case_id), "ResourceNotFoundException"
        )
    )

    marker = ctx.unique_name("over-")
    too_long = (marker + "x" * _BODY_MAX)[: _BODY_MAX + 1]
    got = _refusal(
        lambda: cc.create_related_item(
            domainId=domain_id,
            caseId=case_id,
            type="Comment",
            content={"comment": {"body": too_long, "contentType": "Text/Plain"}},
        )
    )
    # The length bound is enforced at the request-body layer, which answers with its own code.
    assert got == ("BadRequestException", "Invalid request body"), f"over-limit comment refused with {got!r}"

    # The legal neighbour at the limit; the stream starts eventually, so comments are added one
    # at a time with a bounded wait until one's event arrives.
    accepted: dict = {}
    sent_at: dict = {}
    seen: list = []
    delivered = None
    overall = time.monotonic() + _bounded(ctx, _DELIVERY_BUDGET_S)
    for n in range(_MAX_COMMENTS):
        if time.monotonic() >= overall:
            break
        body = (f"at-limit {n} " + "y" * _BODY_MAX)[:_BODY_MAX]
        made = cc.create_related_item(
            domainId=domain_id,
            caseId=case_id,
            type="Comment",
            content={"comment": {"body": body, "contentType": "Text/Plain"}},
        )
        accepted[made["relatedItemId"]] = body
        sent_at[made["relatedItemId"]] = time.monotonic()
        deadline = min(overall, time.monotonic() + _WAIT_PER_COMMENT_S)
        while delivered is None and time.monotonic() < deadline:
            seen.extend(_receive(sqs, url))
            delivered = next(
                (
                    e
                    for e in seen
                    if e.get("detail", {}).get("relatedItem", {}).get("relatedItemId") in accepted
                ),
                None,
            )
        if delivered is not None:
            break
    assert delivered is not None, (
        f"none of {len(accepted)} at-limit comments produced an event; saw {len(seen)} other(s)"
    )
    arrived = time.monotonic()
    item_id = delivered["detail"]["relatedItem"]["relatedItemId"]
    assert delivered["detail"]["eventType"] == "RELATED_ITEM.CREATED", (
        f"the at-limit comment's event type is {delivered['detail']['eventType']!r}"
    )
    body = delivered["detail"]["relatedItem"]["comment"]["body"]
    assert body == accepted[item_id], (
        f"the delivered body ({len(body)} characters) differs from the at-limit body sent"
    )

    # Hold the queue for three times the delivered comment's own delivery latency (at least 10 s):
    # no event may name the refused body or a comment the case does not hold.
    window = max(10.0, 3 * (arrived - sent_at[item_id]))
    hold_until = time.monotonic() + window
    while time.monotonic() < hold_until:
        seen.extend(_receive(sqs, url))
    stray = [
        e
        for e in seen
        if e.get("detail", {}).get("eventType") == "RELATED_ITEM.CREATED"
        and e["detail"].get("relatedItem", {}).get("relatedItemId") not in accepted
    ]
    assert stray == [], f"{len(stray)} comment event(s) for no accepted comment: {stray!r}"
    assert not any(marker in json.dumps(e) for e in seen), "an event carried the refused body"

    stored = _case_comments(cc, domain_id, case_id)
    assert stored == set(accepted), (
        f"the case holds {len(stored)} comment(s), expected exactly the {len(accepted)} accepted"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
