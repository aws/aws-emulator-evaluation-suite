"""case-update-event-carries-post-change-title-to-queue."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "case-update-event-carries-post-change-title-to-queue"
GROUP = "event-stream"
SERVICES = ["connectcases", "events", "sqs"]

_WARMUP_UPDATES = 5
_WAIT_PER_UPDATE_S = 70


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


def _wait_seconds(ctx, wanted):
    left = ctx.time_left()
    return wanted if left is None else max(0.0, min(wanted, left - 90))


def _domain(ctx, cc):
    """A new Cases domain once GetDomain reports it Active: (id, arn)."""
    created = cc.create_domain(name=ctx.unique_name("sim2real-xsvc-updom-"))
    domain_id = created["domainId"]
    ctx.on_cleanup(
        _teardown(lambda: cc.delete_domain(domainId=domain_id), "ResourceNotFoundException")
    )
    stop = time.monotonic() + _wait_seconds(ctx, 180)
    state = cc.get_domain(domainId=domain_id)["domainStatus"]
    while state != "Active" and time.monotonic() < stop:
        time.sleep(2)
        state = cc.get_domain(domainId=domain_id)["domainStatus"]
    assert state == "Active", f"domain status is {state!r}, wanted Active"
    return domain_id, created["domainArn"]


def _drain(sqs, url):
    """Parsed bodies of one long-poll batch, each deleted once read."""
    batch = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=4)
    bodies = []
    for msg in batch.get("Messages", []):
        bodies.append(json.loads(msg["Body"]))
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return bodies


def _title_of(event):
    return event["detail"]["case"].get("fields", {}).get("title", {}).get("value", {}).get("stringValue")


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
    """Updating a case's title publishes a CASE.UPDATED event, routed by an eventType rule to a queue,
    that names title among the changed fields and carries the title as it is after the change.

    Reference: https://docs.aws.amazon.com/connect/latest/adminguide/case-event-streams-sample.html
    Reference: https://docs.aws.amazon.com/connect/latest/adminguide/case-event-streams-enable.html
    """
    cc = ctx.client("connectcases")
    eb = ctx.client("events")
    sqs = ctx.client("sqs")

    domain_id, domain_arn = _domain(ctx, cc)
    template_id = cc.create_template(
        domainId=domain_id, name=ctx.unique_name("sim2real-xsvc-uptpl-"), status="Active"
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

    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-upq-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(
        _teardown(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue")
    )
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]

    rule_name = ctx.unique_name("sim2real-xsvc-uprule-")
    only_updates = {
        "source": ["aws.cases"],
        "detail-type": ["Amazon Connect Cases Change"],
        "resources": [domain_arn],
        "detail": {"eventType": ["CASE.UPDATED"]},
    }
    rule_arn = eb.put_rule(
        Name=rule_name,
        EventPattern=json.dumps(only_updates),
        State="ENABLED",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: eb.delete_rule(Name=rule_name), "ResourceNotFoundException"))
    grant = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "RuleDelivers",
                "Effect": "Allow",
                "Principal": {"Service": "events.amazonaws.com"},
                "Action": "sqs:SendMessage",
                "Resource": queue_arn,
                "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
            }
        ],
    }
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(grant)})
    added = eb.put_targets(Rule=rule_name, Targets=[{"Id": "updates", "Arn": queue_arn}])
    assert added["FailedEntryCount"] == 0, f"target not added: {added['FailedEntries']!r}"
    ctx.on_cleanup(
        _teardown(lambda: eb.remove_targets(Rule=rule_name, Ids=["updates"]), "ResourceNotFoundException")
    )

    case = cc.create_case(
        domainId=domain_id,
        templateId=template_id,
        fields=[
            {"id": "title", "value": {"stringValue": ctx.unique_name("leaking roof ")}},
            {"id": "reference_number", "value": {"stringValue": ctx.unique_name("ref-")}},
        ],
    )
    case_id = case["caseId"]
    ctx.on_cleanup(
        _teardown(lambda: cc.delete_case(domainId=domain_id, caseId=case_id), "ResourceNotFoundException")
    )

    def retitle(label):
        title = ctx.unique_name(f"leaking roof {label} ")
        cc.update_case(
            domainId=domain_id, caseId=case_id, fields=[{"id": "title", "value": {"stringValue": title}}]
        )
        return title

    received = []

    def await_title(title, seconds):
        stop = time.monotonic() + _wait_seconds(ctx, seconds)
        while time.monotonic() < stop:
            received.extend(_drain(sqs, url))
            match = [e for e in received if _title_of(e) == title]
            if match:
                return match[0]
        return None

    # A new rule and a just-enabled event stream start delivering eventually: retitle until one
    # update's event arrives, then grade the event of one more update sent once delivery is live.
    live = None
    for attempt in range(_WARMUP_UPDATES):
        live = await_title(retitle(f"warm {attempt}"), _WAIT_PER_UPDATE_S)
        if live is not None:
            break
    assert live is not None, f"no CASE.UPDATED event reached the queue; received {received!r}"

    final_title = retitle("final")
    event = await_title(final_title, 120)
    assert event is not None, f"the update to {final_title!r} produced no queued event; got {received!r}"

    stored = cc.get_case(domainId=domain_id, caseId=case_id, fields=[{"id": "title"}])["fields"]
    assert stored == [{"id": "title", "value": {"stringValue": final_title}}], (
        f"GetCase title is {stored!r}, expected {final_title!r}"
    )

    kinds = sorted({e["detail"]["eventType"] for e in received})
    assert kinds == ["CASE.UPDATED"], f"the eventType rule let through {kinds!r}"
    assert event["source"] == "aws.cases", f"source {event['source']!r}"
    assert event["detail-type"] == "Amazon Connect Cases Change", f"detail-type {event['detail-type']!r}"
    assert sorted(event["resources"]) == sorted([domain_arn, case["caseArn"]]), (
        f"resources {event['resources']!r} are not the domain and case ARNs"
    )
    detail = event["detail"]
    assert detail["case"]["caseId"] == case_id, f"caseId {detail['case']['caseId']!r}, expected {case_id!r}"
    assert detail["case"]["templateId"] == template_id, (
        f"templateId {detail['case']['templateId']!r}, expected {template_id!r}"
    )
    changed = detail["changedFieldIds"]
    assert "title" in changed and "reference_number" not in changed, (
        f"changedFieldIds {changed!r} should list title and not the untouched reference_number"
    )
    assert detail["case"]["fields"] == {"title": {"value": {"stringValue": final_title}}}, (
        f"event fields {detail['case']['fields']!r}, expected only the post-change title {final_title!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
