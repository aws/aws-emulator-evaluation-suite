"""case-update-refused-for-wrong-value-type-publishes-no-event-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "case-update-refused-for-wrong-value-type-publishes-no-event-rejected"
GROUP = "event-stream"
SERVICES = ["connectcases", "events", "sqs"]

_PRIMING_ROUNDS = 5
_ROUND_WAIT_S = 70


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


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted, expected a refusal: {answer!r}")


def _bounded(ctx, wanted):
    left = ctx.time_left()
    return wanted if left is None else max(0.0, min(wanted, left - 90))


def _active_domain(ctx, cc):
    made = cc.create_domain(name=ctx.unique_name("sim2real-xsvc-rfdom-"))
    domain_id = made["domainId"]
    ctx.on_cleanup(
        _teardown(lambda: cc.delete_domain(domainId=domain_id), "ResourceNotFoundException")
    )
    stop = time.monotonic() + _bounded(ctx, 180)
    status = cc.get_domain(domainId=domain_id)["domainStatus"]
    while status != "Active" and time.monotonic() < stop:
        time.sleep(2)
        status = cc.get_domain(domainId=domain_id)["domainStatus"]
    assert status == "Active", f"domain status {status!r}, wanted Active"
    return domain_id, made["domainArn"]


def _pull(sqs, url):
    """One long-poll batch as parsed events; each message is deleted after it is read."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=4)
    events = []
    for msg in got.get("Messages", []):
        events.append(json.loads(msg["Body"]))
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return events


def _summary(event):
    case = event["detail"]["case"]
    title = case.get("fields", {}).get("summary", {}).get("value", {}).get("stringValue")
    return event["id"], event["detail"]["eventType"], title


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
    """An UpdateCase refused for a boolean where the summary field takes text changes nothing and
    publishes no case event, while accepted updates on either side of it reach the queue.

    Reference: https://docs.aws.amazon.com/connect/latest/adminguide/case-event-streams-enable.html
    Reference: https://docs.aws.amazon.com/cases/latest/APIReference/API_UpdateCase.html
    """
    cc = ctx.client("connectcases")
    eb = ctx.client("events")
    sqs = ctx.client("sqs")

    domain_id, domain_arn = _active_domain(ctx, cc)
    template_id = cc.create_template(
        domainId=domain_id, name=ctx.unique_name("sim2real-xsvc-rftpl-"), status="Active"
    )["templateId"]
    ctx.on_cleanup(
        _teardown(
            lambda: cc.delete_template(domainId=domain_id, templateId=template_id),
            "ResourceNotFoundException",
        )
    )
    cc.put_case_event_configuration(
        domainId=domain_id,
        eventBridge={"enabled": True, "includedData": {"caseData": {"fields": [{"id": "summary"}]}}},
    )

    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-rfq-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(
        _teardown(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue")
    )
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]

    rule_name = ctx.unique_name("sim2real-xsvc-rfrule-")
    rule_arn = eb.put_rule(
        Name=rule_name,
        EventPattern=json.dumps(
            {"source": ["aws.cases"], "detail-type": ["Amazon Connect Cases Change"], "resources": [domain_arn]}
        ),
        State="ENABLED",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: eb.delete_rule(Name=rule_name), "ResourceNotFoundException"))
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
    put = eb.put_targets(Rule=rule_name, Targets=[{"Id": "case-events", "Arn": queue_arn}])
    assert put["FailedEntryCount"] == 0, f"target not added: {put['FailedEntries']!r}"
    ctx.on_cleanup(
        _teardown(lambda: eb.remove_targets(Rule=rule_name, Ids=["case-events"]), "ResourceNotFoundException")
    )

    opened = cc.create_case(
        domainId=domain_id,
        templateId=template_id,
        fields=[
            {"id": "title", "value": {"stringValue": ctx.unique_name("broken hinge ")}},
            {"id": "summary", "value": {"stringValue": ctx.unique_name("opened ")}},
        ],
    )
    case_id = opened["caseId"]
    ctx.on_cleanup(
        _teardown(lambda: cc.delete_case(domainId=domain_id, caseId=case_id), "ResourceNotFoundException")
    )

    sent_at = {}

    def summarise(text):
        sent_at[text] = time.monotonic()
        cc.update_case(
            domainId=domain_id, caseId=case_id, fields=[{"id": "summary", "value": {"stringValue": text}}]
        )

    events = []

    def drain():
        """Pull one batch, stamping each event with the moment it was read."""
        batch = _pull(sqs, url)
        now = time.monotonic()
        events.extend((now, e) for e in batch)

    def arrival(text):
        """Seconds from the update setting ``text`` to its CASE.UPDATED event, or None."""
        seen = [t for t, e in events if _summary(e)[1:] == ("CASE.UPDATED", text)]
        return min(seen) - sent_at[text] if seen else None

    def until_arrived(text, seconds):
        stop = time.monotonic() + _bounded(ctx, seconds)
        while arrival(text) is None and time.monotonic() < stop:
            drain()
        return arrival(text) is not None

    def hold(seconds):
        """Keep draining the queue for the whole window; a window the budget cannot fit fails."""
        if _bounded(ctx, seconds) < seconds:
            raise AssertionError(f"budget too short for a {seconds:.0f} s absence window")
        stop = time.monotonic() + seconds
        while time.monotonic() < stop:
            drain()

    # Delivery through a new rule and a just-enabled stream starts eventually: update until one
    # update's event arrives.
    for n in range(_PRIMING_ROUNDS):
        text = ctx.unique_name(f"primed {n} ")
        summarise(text)
        if until_arrived(text, _ROUND_WAIT_S):
            break
    assert arrival(text) is not None, f"no CASE.UPDATED event reached the queue; received {events!r}"
    accepted = cc.get_case(domainId=domain_id, caseId=case_id, fields=[{"id": "summary"}])["fields"]
    assert accepted == [{"id": "summary", "value": {"stringValue": text}}], (
        f"GetCase summary {accepted!r}, expected the last accepted value {text!r}"
    )

    # A calibrated window, since no structural barrier separates a published event from a slow
    # one: three times the slowest accepted update's delivery, held first so that any event of an
    # accepted update still in flight lands before the refusal and is accounted for by its id.
    window = max(10.0, 3 * max(a for a in map(arrival, sent_at) if a is not None))
    hold(window)
    accounted = {e["id"] for _, e in events}

    def strays():
        """Events received after the refusal that are not the case's creation."""
        return [
            _summary(e)
            for _, e in events
            if e["id"] not in accounted and e["detail"]["eventType"] != "CASE.CREATED"
        ]

    got = _refusal(
        lambda: cc.update_case(
            domainId=domain_id, caseId=case_id, fields=[{"id": "summary", "value": {"booleanValue": True}}]
        )
    )
    assert got == ("ValidationException", "Field 'summary' value should be a stringValue"), (
        f"refused update answered {got!r}"
    )
    held = cc.get_case(domainId=domain_id, caseId=case_id, fields=[{"id": "summary"}])["fields"]
    assert held == accepted, f"summary after the refused update is {held!r}, expected {accepted!r}"

    hold(window)
    assert strays() == [], f"case events arrived after the refused update: {strays()!r}"
    counts = sqs.get_queue_attributes(
        QueueUrl=url,
        AttributeNames=["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"],
    )["Attributes"]
    assert counts == {"ApproximateNumberOfMessages": "0", "ApproximateNumberOfMessagesNotVisible": "0"}, (
        f"queue counts after the absence window are {counts!r}, expected both 0"
    )

    closing = ctx.unique_name("closing ")
    summarise(closing)
    assert until_arrived(closing, 120), f"the accepted update after the refusal sent no event; got {events!r}"
    closing_ids = {e["id"] for _, e in events if _summary(e)[1:] == ("CASE.UPDATED", closing)}
    late = [s for s in strays() if s[0] not in closing_ids]
    assert late == [], f"events beyond the accepted updates reached the queue: {late!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
