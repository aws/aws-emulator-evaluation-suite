"""case-update-naming-unknown-field-rejected-emits-no-event."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "case-update-naming-unknown-field-rejected-emits-no-event"
GROUP = "event-stream"
SERVICES = ["connectcases", "events", "sqs"]

_PRIMING_CASES = 6
_PER_PRIME_S = 75
_PRIME_BUDGET_S = 600
_DELIVERY_WAIT_S = 300
_DEPTH_WAIT_S = 90
_DEPTH = ("ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible", "ApproximateNumberOfMessagesDelayed")
# A field id no domain defines; constant, so the refusal's message carries nothing run-specific.
_UNDEFINED_FIELD = "no_such_field"
_ID_RE = re.compile(r"[A-Za-z0-9\-._/:#=+]{1,500}")


def _bounded(ctx, timeout_s):
    """timeout_s, cut to the time the runner has left less 10 s, so the wait fails first."""
    left = ctx.time_left()
    return timeout_s if left is None else max(1.0, min(timeout_s, left - 10.0))


def _shaped(what, value, arn):
    """An id the create returned: the model's id characters, and the final segment of its own ARN."""
    assert isinstance(value, str) and _ID_RE.fullmatch(value), f"{what} id has an unexpected shape: {value!r}"
    assert isinstance(arn, str) and arn.startswith("arn:") and arn.endswith(f"/{value}"), (
        f"{what} ARN does not end in its id (ARN length {len(arn) if isinstance(arn, str) else arn!r})"
    )
    return value


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call):
    """(code, message) of a call expected to be refused; an acceptance raises."""
    try:
        call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError("UpdateCase naming an undefined field id was accepted")


def _titles_for(sqs, url, case_id):
    """CASE.UPDATED titles for one case from one long-poll batch; messages are deleted as read."""
    titles = []
    for msg in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=4).get("Messages", []):
        detail = json.loads(msg["Body"]).get("detail", {})
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
        if detail.get("eventType") == "CASE.UPDATED" and detail.get("case", {}).get("caseId") == case_id:
            value = detail["case"].get("fields", {}).get("title", {}).get("value", {})
            titles.append(value.get("stringValue"))
    return titles


def _created_ids(sqs, url):
    ids = []
    for msg in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=4).get("Messages", []):
        detail = json.loads(msg["Body"]).get("detail", {})
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
        if detail.get("eventType") == "CASE.CREATED":
            ids.append(detail.get("case", {}).get("caseId"))
    return ids


def _title(cases, domain_id, case_id):
    got = cases.get_case(domainId=domain_id, caseId=case_id, fields=[{"id": "title"}])["fields"]
    return [f["value"].get("stringValue") for f in got if f["id"] == "title"]


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:eventing",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """An UpdateCase that names a field id the domain never defined is refused whole: no CASE.UPDATED
    event carries the title sent beside it, while valid retitles before and just after it arrive.
    """
    sqs = ctx.client("sqs")
    cases = ctx.client("connectcases")
    bus = ctx.client("events")

    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-casebad-"), tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(
        _teardown(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue")
    )
    qarn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    dom = cases.create_domain(name=ctx.unique_name("sim2real-xsvc-casebad-"))
    domain_id = _shaped("domain", dom["domainId"], dom["domainArn"])
    ctx.on_cleanup(_teardown(lambda: cases.delete_domain(domainId=domain_id), "ResourceNotFoundException"))
    give_up = time.monotonic() + 180
    status = dom["domainStatus"]
    while status != "Active":
        assert status == "CreationInProgress", f"the Cases domain ended creation as {status!r}"
        assert time.monotonic() < give_up, f"the Cases domain is still {status!r} after 180s"
        time.sleep(2)
        status = cases.get_domain(domainId=domain_id)["domainStatus"]
    made = cases.create_template(
        domainId=domain_id, name=ctx.unique_name("sim2real-xsvc-casebad-tpl-"), status="Active"
    )
    tpl = _shaped("template", made["templateId"], made["templateArn"])
    ctx.on_cleanup(
        _teardown(lambda: cases.delete_template(domainId=domain_id, templateId=tpl), "ResourceNotFoundException")
    )
    cases.put_case_event_configuration(
        domainId=domain_id,
        eventBridge={"enabled": True, "includedData": {"caseData": {"fields": [{"id": "title"}]}}},
    )

    rule = ctx.unique_name("sim2real-xsvc-casebad-")
    rule_arn = bus.put_rule(
        Name=rule,
        EventPattern=json.dumps({"source": ["aws.cases"], "resources": [dom["domainArn"]]}),
        State="ENABLED",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: bus.delete_rule(Name=rule), "ResourceNotFoundException"))
    statement = {
        "Effect": "Allow",
        "Principal": {"Service": "events.amazonaws.com"},
        "Action": "sqs:SendMessage",
        "Resource": qarn,
        "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
    }
    sqs.set_queue_attributes(
        QueueUrl=url, Attributes={"Policy": json.dumps({"Version": "2012-10-17", "Statement": [statement]})}
    )
    put = bus.put_targets(Rule=rule, Targets=[{"Id": "q", "Arn": qarn}])
    assert put["FailedEntryCount"] == 0, f"PutTargets refused the queue: {put['FailedEntries']!r}"
    ctx.on_cleanup(_teardown(lambda: bus.remove_targets(Rule=rule, Ids=["q"]), "ResourceNotFoundException"))

    # Delivery starts eventually; prime the path until one case's CASE.CREATED arrives.
    case_ids = []
    target = None
    prime_end = time.monotonic() + _bounded(ctx, _PRIME_BUDGET_S)
    for i in range(_PRIMING_CASES):
        if time.monotonic() >= prime_end:
            break
        made = cases.create_case(
            domainId=domain_id,
            templateId=tpl,
            fields=[{"id": "title", "value": {"stringValue": f"headset crackles {i}"}}],
        )
        cid = _shaped("case", made["caseId"], made["caseArn"])
        ctx.on_cleanup(
            _teardown(lambda c=cid: cases.delete_case(domainId=domain_id, caseId=c), "ResourceNotFoundException")
        )
        case_ids.append(cid)
        stop = min(prime_end, time.monotonic() + _PER_PRIME_S)
        while target is None and time.monotonic() < stop:
            target = next((c for c in _created_ids(sqs, url) if c in case_ids), None)
        if target is not None:
            break
    assert target is not None, f"none of {len(case_ids)} cases produced a CASE.CREATED event"
    original = _title(cases, domain_id, target)

    # From here the queue receives only this case's CASE.UPDATED events, so its depth is a clean observable.
    narrowed = {
        "source": ["aws.cases"],
        "resources": [dom["domainArn"]],
        "detail": {"eventType": ["CASE.UPDATED"], "case": {"caseId": [target]}},
    }
    assert bus.put_rule(Name=rule, EventPattern=json.dumps(narrowed), State="ENABLED")["RuleArn"] == rule_arn

    # Positive control: a valid retitle of the same case is delivered; its latency L calibrates the hold.
    first_ok = ctx.unique_name("headset swapped ")
    cases.update_case(domainId=domain_id, caseId=target, fields=[{"id": "title", "value": {"stringValue": first_ok}}])
    seen = []
    started = time.monotonic()
    wait_s = _bounded(ctx, _DELIVERY_WAIT_S)
    while first_ok not in seen:
        assert time.monotonic() - started < wait_s, (
            f"the valid retitle produced no CASE.UPDATED within {wait_s:.0f}s; titles seen {seen!r}"
        )
        seen.extend(_titles_for(sqs, url, target))
    latency = time.monotonic() - started

    refused_title = ctx.unique_name("must not apply ")
    code, message = _refusal(
        lambda: cases.update_case(
            domainId=domain_id,
            caseId=target,
            fields=[
                {"id": "title", "value": {"stringValue": refused_title}},
                {"id": _UNDEFINED_FIELD, "value": {"stringValue": "x"}},
            ],
        )
    )
    refused_at = time.monotonic()
    now = _title(cases, domain_id, target)
    # Twin control in the same instant: a valid retitle sent as soon as the refusal returns.
    second_ok = ctx.unique_name("headset replaced ")
    cases.update_case(domainId=domain_id, caseId=target, fields=[{"id": "title", "value": {"stringValue": second_ok}}])
    # The code is exact; of the message only its fixed lead and the field it names are pinned.
    assert code == "ValidationException", f"UpdateCase naming an undefined field answered {code!r}: {message!r}"
    assert message.startswith("Unknown field Ids: ") and message.endswith("no_such_field"), (
        f"the refusal does not name the undefined field {_UNDEFINED_FIELD!r}: {message!r}"
    )
    assert now == [first_ok], f"after the refused update the title reads {now!r}, expected {[first_ok]!r}"

    wait_s = _bounded(ctx, _DELIVERY_WAIT_S)
    while second_ok not in seen:
        assert time.monotonic() - refused_at < wait_s, (
            f"the retitle beside the refusal produced no CASE.UPDATED within {wait_s:.0f}s; titles {seen!r}"
        )
        seen.extend(_titles_for(sqs, url, target))
    latency = max(latency, time.monotonic() - refused_at)

    # Hold the absence for three times the slower of the two measured deliveries, draining as it runs.
    hold_until = refused_at + 3 * latency
    while time.monotonic() < hold_until:
        seen.extend(_titles_for(sqs, url, target))
    # The approximate counters may lag the deletes, so the depth is polled to zero, never drained here.
    empty = dict.fromkeys(_DEPTH, "0")
    depth_end = time.monotonic() + _bounded(ctx, _DEPTH_WAIT_S)
    depth = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=list(_DEPTH))["Attributes"]
    while depth != empty:
        assert time.monotonic() < depth_end, f"the queue still holds messages after the hold: {depth!r}"
        time.sleep(2)
        depth = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=list(_DEPTH))["Attributes"]
    late = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=4).get("Messages", [])
    assert late == [], f"a receive after the hold returned {len(late)} message(s)"
    assert refused_title not in seen, f"a CASE.UPDATED event carried the refused title; titles seen {seen!r}"
    assert original != [first_ok], f"the case title never moved from {original!r}"
    assert _title(cases, domain_id, target) == [second_ok], "the valid retitle after the refusal did not apply"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
