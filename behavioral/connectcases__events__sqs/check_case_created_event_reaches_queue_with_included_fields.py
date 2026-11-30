"""case-created-event-reaches-queue-with-included-fields."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "case-created-event-reaches-queue-with-included-fields"
GROUP = "event-stream"
SERVICES = ["connectcases", "events", "sqs"]

_MAX_CASES = 6
_PER_CASE_WAIT_S = 75
_EVENT_BUDGET_S = 600


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _active_domain(ctx, cc):
    name = ctx.unique_name("sim2real-xsvc-casedom-")
    made = cc.create_domain(name=name)
    domain_id = made["domainId"]
    ctx.on_cleanup(_teardown(lambda: cc.delete_domain(domainId=domain_id), "ResourceNotFoundException"))
    deadline = time.monotonic() + 120
    status = cc.get_domain(domainId=domain_id)["domainStatus"]
    while status == "CreationInProgress" and time.monotonic() < deadline:
        time.sleep(2)
        status = cc.get_domain(domainId=domain_id)["domainStatus"]
    assert status == "Active", f"Cases domain settled in {status!r}, expected Active"
    return domain_id, made["domainArn"]


def _events(sqs, url):
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5)
    return [json.loads(m["Body"]) for m in got.get("Messages", [])]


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
    """With case event streaming on, creating a case puts a CASE.CREATED event on the default bus
    that a rule delivers to a queue, naming the case and carrying the included title field but
    not the reference number the case also set.

    Reference: https://docs.aws.amazon.com/connect/latest/adminguide/case-event-streams-enable.html
    """
    cc = ctx.client("connectcases")
    events = ctx.client("events")
    sqs = ctx.client("sqs")

    domain_id, domain_arn = _active_domain(ctx, cc)
    template_id = cc.create_template(
        domainId=domain_id, name=ctx.unique_name("sim2real-xsvc-casetpl-"), status="Active"
    )["templateId"]
    ctx.on_cleanup(
        _teardown(
            lambda: cc.delete_template(domainId=domain_id, templateId=template_id),
            "ResourceNotFoundException",
        )
    )
    cc.put_case_event_configuration(
        domainId=domain_id,
        eventBridge={"enabled": True, "includedData": {"caseData": {"fields": [{"id": "title"}]}}},
    )

    queue = ctx.unique_name("sim2real-xsvc-caseq-")
    url = sqs.create_queue(QueueName=queue, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(
        _teardown(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue")
    )
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    rule = ctx.unique_name("sim2real-xsvc-caserule-")
    pattern = {"source": ["aws.cases"], "detail-type": ["Amazon Connect Cases Change"], "resources": [domain_arn]}
    rule_arn = events.put_rule(
        Name=rule, EventPattern=json.dumps(pattern), State="ENABLED", Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule), "ResourceNotFoundException"))
    policy = {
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
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})
    put = events.put_targets(Rule=rule, Targets=[{"Id": "case-queue", "Arn": queue_arn}])
    assert put["FailedEntryCount"] == 0, f"PutTargets failed entries: {put['FailedEntries']!r}"
    ctx.on_cleanup(
        _teardown(lambda: events.remove_targets(Rule=rule, Ids=["case-queue"]), "ResourceNotFoundException")
    )

    # A new rule and a just-enabled stream take effect eventually, so cases are opened one at a time,
    # each given a bounded wait, until one's CASE.CREATED event arrives; that event is graded.
    opened = {}
    seen = []
    event = None
    overall = time.monotonic() + _EVENT_BUDGET_S
    for attempt in range(_MAX_CASES):
        title = ctx.unique_name(f"printer on fire {attempt} ")
        # Set on the case but left out of includedData, so the event must not carry it.
        reference = uuid.uuid4().hex[:16]
        made = cc.create_case(
            domainId=domain_id,
            templateId=template_id,
            fields=[
                {"id": "title", "value": {"stringValue": title}},
                {"id": "reference_number", "value": {"stringValue": reference}},
            ],
        )
        ctx.on_cleanup(
            _teardown(
                lambda cid=made["caseId"]: cc.delete_case(domainId=domain_id, caseId=cid),
                "ResourceNotFoundException",
            )
        )
        opened[made["caseId"]] = (title, made["caseArn"], reference)
        deadline = min(overall, time.monotonic() + _PER_CASE_WAIT_S)
        while event is None and time.monotonic() < deadline:
            seen.extend(_events(sqs, url))
            event = next(
                (
                    e for e in seen
                    if e.get("detail", {}).get("eventType") == "CASE.CREATED"
                    and e["detail"].get("case", {}).get("caseId") in opened
                ),
                None,
            )
        if event is not None:
            break
    assert event is not None, f"none of {len(opened)} cases produced a CASE.CREATED event; saw {seen!r}"
    title, case_arn, reference = opened[event["detail"]["case"]["caseId"]]
    stored = cc.get_case(
        domainId=domain_id, caseId=event["detail"]["case"]["caseId"], fields=[{"id": "reference_number"}]
    )["fields"]
    assert stored == [{"id": "reference_number", "value": {"stringValue": reference}}], (
        f"the case does not hold the reference number it was created with: {stored!r}"
    )

    assert event["source"] == "aws.cases", f"event source {event['source']!r}"
    assert event["detail-type"] == "Amazon Connect Cases Change", f"detail-type {event['detail-type']!r}"
    assert event["account"] == ctx.account and event["region"] == ctx.region, (
        f"event account/region shapes differ: region {event['region']!r}"
    )
    assert set(event["resources"]) == {domain_arn, case_arn}, (
        f"event resources {event['resources']!r} do not name exactly the domain and the case"
    )
    case = event["detail"]["case"]
    assert case["templateId"] == template_id, f"event templateId {case['templateId']!r}, expected {template_id!r}"
    assert case["fields"] == {"title": {"value": {"stringValue": title}}}, (
        f"event case fields {case['fields']!r}, expected only the included title {title!r}, "
        "without the excluded reference_number"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
