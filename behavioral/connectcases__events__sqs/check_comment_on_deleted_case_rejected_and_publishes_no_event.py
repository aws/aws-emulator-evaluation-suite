"""comment-on-deleted-case-rejected-and-publishes-no-event."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "comment-on-deleted-case-rejected-and-publishes-no-event"
GROUP = "event-stream"
SERVICES = ["connectcases", "events", "sqs"]

_WARMUP_COMMENTS = 4
_WAIT_PER_COMMENT_S = 50


def _bounded(ctx, timeout_s):
    """timeout_s, cut to the time the runner has left less 10 s, so the wait fails first."""
    left = ctx.time_left()
    return timeout_s if left is None else max(1.0, min(timeout_s, left - 10.0))


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the error ``fn`` raises; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _comment_events(sqs, url):
    """One receive; deletes what it got and returns the related items the events name."""
    msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5).get("Messages", [])
    for m in msgs:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return [json.loads(m["Body"])["detail"]["relatedItem"] for m in msgs]


def _case_comments(cc, domain_id, case_id):
    """Every comment on the case, followed across pages, as {relatedItemId: body}."""
    out, token = {}, None
    while True:
        kw = {"domainId": domain_id, "caseId": case_id, "filters": [{"comment": {}}]}
        if token:
            kw["nextToken"] = token
        page = cc.search_related_items(**kw)
        out.update({r["relatedItemId"]: r["content"]["comment"]["body"] for r in page["relatedItems"]})
        token = page.get("nextToken")
        if not token:
            return out


def _comment(cc, domain_id, case_id, body):
    return cc.create_related_item(
        domainId=domain_id,
        caseId=case_id,
        type="Comment",
        content={"comment": {"body": body, "contentType": "Text/Plain"}},
    )["relatedItemId"]


def _await_item(sqs, url, wanted, seen, budget_s):
    """Seconds until an event for one of ``wanted`` arrives, or None after ``budget_s``."""
    start = time.monotonic()
    while time.monotonic() - start < budget_s:
        seen.extend(_comment_events(sqs, url))
        if any(i["relatedItemId"] in wanted for i in seen):
            return time.monotonic() - start
    return None


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:eventing",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A comment on a deleted case is refused with ResourceNotFoundException and publishes no event,
    while a comment on a live case of the same domain reaches the queue through the same rule.

    Reference: https://docs.aws.amazon.com/connect/latest/adminguide/case-event-streams-enable.html
    Reference: https://docs.aws.amazon.com/cases/latest/APIReference/API_CreateRelatedItem.html
    """
    cc = ctx.client("connectcases")
    events = ctx.client("events")
    sqs = ctx.client("sqs")

    made = cc.create_domain(name=ctx.unique_name("sim2real-xsvc-ccdom-"))
    domain_id, domain_arn = made["domainId"], made["domainArn"]
    ctx.on_cleanup(_teardown(lambda: cc.delete_domain(domainId=domain_id), "ResourceNotFoundException"))
    limit = time.monotonic() + 180
    while (state := cc.get_domain(domainId=domain_id)["domainStatus"]) == "CreationInProgress":
        assert time.monotonic() < limit, "the Cases domain stayed CreationInProgress for 180s"
        time.sleep(2)
    assert state == "Active", f"the Cases domain settled in {state!r}, expected 'Active'"
    template_id = cc.create_template(
        domainId=domain_id, name=ctx.unique_name("sim2real-xsvc-cctpl-"), status="Active"
    )["templateId"]
    cc.put_case_event_configuration(
        domainId=domain_id,
        eventBridge={"enabled": True, "includedData": {"relatedItemData": {"includeContent": False}}},
    )

    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-ccq-"), tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    rule = ctx.unique_name("sim2real-xsvc-ccrule-")
    pattern = {
        "source": ["aws.cases"],
        "resources": [domain_arn],
        "detail": {"eventType": ["RELATED_ITEM.CREATED"]},
    }
    rule_arn = events.put_rule(
        Name=rule, EventPattern=json.dumps(pattern), State="ENABLED", Tags=[{"Key": "sim2real", "Value": CHECK}]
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
    put = events.put_targets(Rule=rule, Targets=[{"Id": "q", "Arn": queue_arn}])
    assert put["FailedEntryCount"] == 0, f"PutTargets reported failures: {put['FailedEntries']!r}"
    ctx.on_cleanup(_teardown(lambda: events.remove_targets(Rule=rule, Ids=["q"]), "ResourceNotFoundException"))

    cases = {}
    for role in ("live", "doomed"):
        cid = cc.create_case(
            domainId=domain_id,
            templateId=template_id,
            fields=[{"id": "title", "value": {"stringValue": ctx.unique_name(f"{role} printer jam ")}}],
        )["caseId"]
        ctx.on_cleanup(_teardown(lambda c=cid: cc.delete_case(domainId=domain_id, caseId=c), "ResourceNotFoundException"))
        cases[role] = cid
    live, doomed = cases["live"], cases["doomed"]

    # Positive control: comments on the live case until one's event arrives through the rule.
    seen = []
    control = set()
    for n in range(_WARMUP_COMMENTS):
        budget_s = _bounded(ctx, _WAIT_PER_COMMENT_S)
        control.add(_comment(cc, domain_id, live, f"control note {n}"))
        arrived = _await_item(sqs, url, control, seen, budget_s) is not None
        if arrived or budget_s < _WAIT_PER_COMMENT_S:
            break
    assert any(i["relatedItemId"] in control for i in seen), f"no control comment event arrived; got {seen!r}"

    cc.delete_case(domainId=domain_id, caseId=doomed)
    gone = _refusal(lambda: cc.get_case(domainId=domain_id, caseId=doomed, fields=[{"id": "title"}]))
    want_gone = ("ResourceNotFoundException", f"A case with id '{doomed}' could not be found.")
    assert gone == want_gone, f"GetCase on the deleted case answered {gone!r}, expected {want_gone!r}"

    got = _refusal(lambda: _comment(cc, domain_id, doomed, "note on a closed file"))
    want = ("ResourceNotFoundException", "A case with the specified ID was not found.")
    assert got == want, f"CreateRelatedItem on the deleted case answered {got!r}, expected {want!r}"

    # Barrier: a comment on the live case, sent after the refusal, must arrive; the refused comment
    # is then held absent for three times that delivery's latency.
    barrier = _comment(cc, domain_id, live, "control note after the refusal")
    barrier_s = _bounded(ctx, 120.0)
    latency = _await_item(sqs, url, {barrier}, seen, barrier_s)
    assert latency is not None, (
        f"the barrier comment's event never arrived within {barrier_s:.0f}s; got {seen!r}"
    )
    hold = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < hold:
        seen.extend(_comment_events(sqs, url))
    stray = [i for i in seen if i["caseId"] != live]
    assert stray == [], f"{len(stray)} related-item event(s) name a case other than the live one: {stray!r}"
    left = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["ApproximateNumberOfMessages"])["Attributes"]
    assert left["ApproximateNumberOfMessages"] == "0", f"the queue still counts {left!r} undelivered events"

    # The live case holds exactly the comments that were accepted.
    held = set(_case_comments(cc, domain_id, live))
    assert held == control | {barrier}, (
        f"the live case holds {len(held)} comment(s); {len(control | {barrier})} were accepted"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
