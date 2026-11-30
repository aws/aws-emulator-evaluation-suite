"""case-created-while-event-stream-disabled-not-delivered."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "case-created-while-event-stream-disabled-not-delivered"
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


def _domain_with_template(ctx, cc):
    """An Active Cases domain and an Active template in it: (domain id, domain ARN, template id)."""
    made = cc.create_domain(name=ctx.unique_name("sim2real-xsvc-casedom-"))
    domain_id = made["domainId"]
    ctx.on_cleanup(_teardown(lambda: cc.delete_domain(domainId=domain_id), "ResourceNotFoundException"))
    deadline = time.monotonic() + 120
    status = cc.get_domain(domainId=domain_id)["domainStatus"]
    while status == "CreationInProgress" and time.monotonic() < deadline:
        time.sleep(2)
        status = cc.get_domain(domainId=domain_id)["domainStatus"]
    assert status == "Active", f"Cases domain settled in {status!r}, expected Active"
    template_id = cc.create_template(
        domainId=domain_id, name=ctx.unique_name("sim2real-xsvc-casetpl-"), status="Active"
    )["templateId"]
    ctx.on_cleanup(
        _teardown(
            lambda: cc.delete_template(domainId=domain_id, templateId=template_id),
            "ResourceNotFoundException",
        )
    )
    return domain_id, made["domainArn"], template_id


def _new_case(ctx, cc, domain_id, template_id, title):
    case_id = cc.create_case(
        domainId=domain_id, templateId=template_id, fields=[{"id": "title", "value": {"stringValue": title}}]
    )["caseId"]
    ctx.on_cleanup(
        _teardown(lambda: cc.delete_case(domainId=domain_id, caseId=case_id), "ResourceNotFoundException")
    )
    return case_id


def _first_delivered(ctx, cc, sqs, url, domain_id, template_id, label, seen):
    """Open cases one at a time, each with a bounded wait, until one's event reaches the queue.

    A new rule and a just-enabled stream take effect eventually; returns the delivered case id.
    """
    opened = []
    overall = time.monotonic() + _EVENT_BUDGET_S
    for attempt in range(_MAX_CASES):
        opened.append(_new_case(ctx, cc, domain_id, template_id, f"{label} {attempt}"))
        deadline = min(overall, time.monotonic() + _PER_CASE_WAIT_S)
        while time.monotonic() < deadline:
            seen.extend(_case_ids(sqs, url))
            hit = next((cid for cid in opened if cid in seen), None)
            if hit:
                return hit
    raise AssertionError(f"none of {len(opened)} cases opened as {label!r} produced an event; saw {seen!r}")


def _case_ids(sqs, url):
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
    ids = []
    for m in got.get("Messages", []):
        ids.append(json.loads(m["Body"]).get("detail", {}).get("case", {}).get("caseId"))
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return ids


@tags(
    "axis:negative-delivery",
    "cap:c2",
    "concern:eventing",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A case in a domain whose EventBridge case events are off emits nothing while a twin domain's
    case reaches the queue through the same rule; once events are on, its next case arrives too.
    """
    cc = ctx.client("connectcases")
    events = ctx.client("events")
    sqs = ctx.client("sqs")

    on_id, on_arn, on_template = _domain_with_template(ctx, cc)
    off_id, off_arn, off_template = _domain_with_template(ctx, cc)
    cc.put_case_event_configuration(domainId=on_id, eventBridge={"enabled": True})
    cc.put_case_event_configuration(domainId=off_id, eventBridge={"enabled": False})
    off_config = cc.get_case_event_configuration(domainId=off_id)["eventBridge"]
    assert off_config["enabled"] is False, f"the quiet domain reads its event configuration as {off_config!r}"

    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-caseq-"), tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(
        _teardown(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue")
    )
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    rule = ctx.unique_name("sim2real-xsvc-caserule-")
    pattern = {"source": ["aws.cases"], "resources": [on_arn, off_arn]}
    rule_arn = events.put_rule(
        Name=rule, EventPattern=json.dumps(pattern), State="ENABLED", Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule), "ResourceNotFoundException"))
    grant = {
        "Effect": "Allow",
        "Principal": {"Service": "events.amazonaws.com"},
        "Action": "sqs:SendMessage",
        "Resource": queue_arn,
        "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
    }
    sqs.set_queue_attributes(
        QueueUrl=url, Attributes={"Policy": json.dumps({"Version": "2012-10-17", "Statement": [grant]})}
    )
    put = events.put_targets(Rule=rule, Targets=[{"Id": "case-queue", "Arn": queue_arn}])
    assert put["FailedEntryCount"] == 0, f"PutTargets failed entries: {put['FailedEntries']!r}"
    ctx.on_cleanup(
        _teardown(lambda: events.remove_targets(Rule=rule, Ids=["case-queue"]), "ResourceNotFoundException")
    )

    seen = []
    _first_delivered(ctx, cc, sqs, url, on_id, on_template, "warm-up with case events on", seen)

    quiet_id = _new_case(ctx, cc, off_id, off_template, "opened with case events off")
    control_id = _new_case(ctx, cc, on_id, on_template, "opened with case events on")
    start = time.monotonic()
    while control_id not in seen:
        assert time.monotonic() - start < _EVENT_BUDGET_S, (
            f"the control domain's case produced no event within {_EVENT_BUDGET_S}s; saw case ids {seen!r}"
        )
        seen.extend(_case_ids(sqs, url))
    latency = time.monotonic() - start

    # The control's arrival is the barrier; hold a further window sized from its latency.
    window_end = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < window_end:
        seen.extend(_case_ids(sqs, url))
    stray = [cid for cid in seen if cid == quiet_id]
    assert stray == [], f"{len(stray)} event(s) arrived for the case in the domain with case events off"
    kept = cc.get_case(domainId=off_id, caseId=quiet_id, fields=[{"id": "title"}])["fields"]
    assert kept == [{"id": "title", "value": {"stringValue": "opened with case events off"}}], (
        f"the case in the quiet domain reads back as {kept!r}"
    )

    cc.put_case_event_configuration(domainId=off_id, eventBridge={"enabled": True})
    _first_delivered(ctx, cc, sqs, url, off_id, off_template, "opened after case events were turned on", seen)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
