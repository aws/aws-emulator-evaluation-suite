"""approval-rule-template-create-and-update-reach-a-rule-queue-with-the-template-digest."""
from __future__ import annotations

import hashlib
import json
import re
import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "approval-rule-template-create-and-update-reach-a-rule-queue-with-the-template-digest"
GROUP = "eventing"
SERVICES = ["codecommit", "events", "sqs"]

_DETAIL_TYPE = "CodeCommit Approval Rule Template Change"
# CodeCommit delivers to EventBridge on a best-effort basis; every wait is bounded.
_WAIT_S = 60.0
_SENDS = 3
# A custom source the rule also matches, so its liveness is shown without a CodeCommit change.
_LIVENESS_SOURCE = "com.example.review-gates"
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _content(approvals: int) -> str:
    """Template content in compact JSON, the form whose SHA-256 the service reports."""
    return json.dumps(
        {
            "Version": "2018-11-08",
            "DestinationReferences": ["refs/heads/main"],
            "Statements": [{"Type": "Approvers", "NumberOfApprovalsNeeded": approvals}],
        },
        separators=(",", ":"),
    )


def _event_time(text: str) -> datetime:
    """An event date such as ``Wed Nov 06 19:02:14 UTC 2019`` as an aware datetime."""
    return datetime.strptime(text, "%a %b %d %H:%M:%S UTC %Y").replace(tzinfo=timezone.utc)


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _rule_is_live(ctx, events, sqs, url: str, marker: str, tries: int = 18) -> bool:
    """Put custom events the rule also matches until one reaches the queue: the rule is live."""
    for _ in range(tries):
        if ctx.time_left() < 120:
            return False
        sent = events.put_events(
            Entries=[
                {
                    "Source": _LIVENESS_SOURCE,
                    "DetailType": _DETAIL_TYPE,
                    "Detail": json.dumps({"approvalRuleTemplateName": marker}),
                }
            ]
        )
        assert sent["FailedEntryCount"] == 0, f"PutEvents refused the liveness event: {sent!r}"
        got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5)
        for msg in got.get("Messages", []):
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
            if json.loads(msg["Body"]).get("source") == _LIVENESS_SOURCE:
                return True
    return False


def _next_event(
    ctx, sqs, url: str, name: str, kind: str, wait_s: float, digest: str | None = None
) -> dict | None:
    """The first queued ``kind`` event for template ``name`` (and ``digest``, if given), else None."""
    deadline = time.monotonic() + min(wait_s, ctx.time_left() - 45)
    while time.monotonic() < deadline:
        got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5)
        for msg in got.get("Messages", []):
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
            body = json.loads(msg["Body"])
            detail = body.get("detail", {})
            if detail.get("approvalRuleTemplateName") != name or detail.get("event") != kind:
                continue
            if digest is None or detail.get("approvalRuleTemplateContentSha256") == digest:
                return body
    return None


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:eventing",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """Creating and then editing an approval rule template each put a CodeCommit Approval Rule
    Template Change event on the default bus naming the template's id, name, caller, dates and
    the SHA-256 of the content each call stored, so a rule routes both to its queue.
    """
    cc = ctx.client("codecommit")
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    stem = ctx.unique_name("sim2real-xsvc-art-")
    rule = ctx.unique_name("sim2real-xsvc-artr-")

    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-artq-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(
        _teardown(
            lambda: sqs.delete_queue(QueueUrl=url),
            "AWS.SimpleQueueService.NonExistentQueue",
            "QueueDoesNotExist",
        )
    )
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])[
        "Attributes"
    ]["QueueArn"]

    rule_arn = events.put_rule(
        Name=rule,
        EventPattern=json.dumps(
            {
                "source": ["aws.codecommit", _LIVENESS_SOURCE],
                "detail-type": [_DETAIL_TYPE],
                "detail": {"approvalRuleTemplateName": [{"prefix": stem}]},
            }
        ),
        State="ENABLED",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["RuleArn"]
    ctx.on_cleanup(
        _teardown(lambda: events.delete_rule(Name=rule), "ResourceNotFoundException")
    )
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
    put = events.put_targets(Rule=rule, Targets=[{"Id": "art-queue", "Arn": queue_arn}])
    assert put["FailedEntryCount"] == 0, f"PutTargets refused the queue: {put['FailedEntries']!r}"
    ctx.on_cleanup(
        _teardown(
            lambda: events.remove_targets(Rule=rule, Ids=["art-queue"]),
            "ResourceNotFoundException",
        )
    )

    # A new rule matches only once it has propagated; a delivered custom event proves it has.
    assert _rule_is_live(ctx, events, sqs, url, f"{stem}-liveness"), (
        "no liveness event reached the rule's queue"
    )

    # Delivery is best effort: a lost event is answered by a fresh template, at most _SENDS times.
    body = _content(1)
    created = None
    for n in range(_SENDS):
        template = f"{stem}-gate{n}"
        made = cc.create_approval_rule_template(
            approvalRuleTemplateName=template,
            approvalRuleTemplateContent=body,
            approvalRuleTemplateDescription="two-step review gate",
        )["approvalRuleTemplate"]
        ctx.on_cleanup(
            _teardown(
                lambda t=template: cc.delete_approval_rule_template(approvalRuleTemplateName=t),
                "ApprovalRuleTemplateDoesNotExistException",
            )
        )
        assert _UUID.fullmatch(made["approvalRuleTemplateId"]), (
            f"approvalRuleTemplateId {made['approvalRuleTemplateId']!r} is not a UUID"
        )
        assert re.match(
            rf"arn:aws:(iam|sts)::{re.escape(ctx.account)}:", made["lastModifiedUser"]
        ), f"lastModifiedUser {made['lastModifiedUser']!r} is not an IAM or STS ARN of this account"
        created = _next_event(ctx, sqs, url, template, "approvalRuleTemplateCreated", _WAIT_S)
        if created is not None:
            break
    assert created is not None, f"no approvalRuleTemplateCreated event in {_SENDS} creates"
    assert created["detail-type"] == _DETAIL_TYPE, f"detail-type was {created['detail-type']!r}"
    assert created["source"] == "aws.codecommit", f"source was {created['source']!r}"
    assert created["account"] == ctx.account, "the event names another account"
    assert created["region"] == ctx.region, f"region was {created['region']!r}"
    assert created["resources"] == [], f"resources were {created['resources']!r}, expected []"
    detail = created["detail"]
    assert detail["approvalRuleTemplateId"] == made["approvalRuleTemplateId"], (
        "the created event names a template id other than the one CreateApprovalRuleTemplate "
        f"returned (shape {len(detail['approvalRuleTemplateId'])} chars)"
    )
    local = hashlib.sha256(body.encode()).hexdigest()
    assert made["ruleContentSha256"] == local, (
        f"ruleContentSha256 {made['ruleContentSha256']!r} is not the SHA-256 of the content sent"
    )
    assert detail["approvalRuleTemplateContentSha256"] == local, (
        f"the created event's digest {detail['approvalRuleTemplateContentSha256']!r} is not the "
        f"SHA-256 of the content sent, {local!r}"
    )
    assert detail["callerUserArn"] == made["lastModifiedUser"], (
        "the created event's callerUserArn is not the template's lastModifiedUser"
    )
    assert detail["repositories"] == {}, f"repositories were {detail['repositories']!r}"
    assert _event_time(detail["creationDate"]) == made["creationDate"].replace(microsecond=0), (
        f"event creationDate {detail['creationDate']!r} vs template {made['creationDate']!r}"
    )

    # Each edit that goes unannounced is followed by one more, each with content of its own.
    prior = made["ruleContentSha256"]
    updated = None
    for n in range(_SENDS):
        new_body = _content(2 + n)
        edited = cc.update_approval_rule_template_content(
            approvalRuleTemplateName=template,
            newRuleContent=new_body,
            existingRuleContentSha256=prior,
        )["approvalRuleTemplate"]
        updated = _next_event(
            ctx, sqs, url, template, "approvalRuleTemplateUpdated", _WAIT_S,
            digest=hashlib.sha256(new_body.encode()).hexdigest(),
        )
        if updated is not None:
            break
        prior = edited["ruleContentSha256"]
    assert updated is not None, f"no approvalRuleTemplateUpdated event in {_SENDS} edits"
    udetail = updated["detail"]
    assert udetail["approvalRuleTemplateId"] == made["approvalRuleTemplateId"], (
        "the updated event names a different template id than the one created"
    )
    new_local = hashlib.sha256(new_body.encode()).hexdigest()
    assert udetail["approvalRuleTemplateContentSha256"] == new_local, (
        f"the updated event's digest {udetail['approvalRuleTemplateContentSha256']!r} is not the "
        f"SHA-256 of the new content, {new_local!r}"
    )
    assert udetail["creationDate"] == detail["creationDate"], (
        f"the edit moved creationDate from {detail['creationDate']!r} to {udetail['creationDate']!r}"
    )
    assert _event_time(udetail["lastModifiedDate"]) == edited["lastModifiedDate"].replace(
        microsecond=0
    ), f"event lastModifiedDate {udetail['lastModifiedDate']!r} vs {edited['lastModifiedDate']!r}"

    stored = cc.get_approval_rule_template(approvalRuleTemplateName=template)[
        "approvalRuleTemplate"
    ]
    assert stored["ruleContentSha256"] == new_local, (
        f"GetApprovalRuleTemplate reports digest {stored['ruleContentSha256']!r}, not {new_local!r}"
    )
    assert json.loads(stored["approvalRuleTemplateContent"]) == json.loads(new_body), (
        f"stored content was {stored['approvalRuleTemplateContent']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
