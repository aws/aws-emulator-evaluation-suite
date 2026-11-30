"""batch-associate-approval-rule-template-event-names-the-template-caller-and-its-dates."""
from __future__ import annotations

import hashlib
import json
import re
import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-associate-approval-rule-template-event-names-the-template-caller-and-its-dates"
GROUP = "eventing"
SERVICES = ["codecommit", "events", "sqs"]

_DETAIL_TYPE = "CodeCommit Approval Rule Template Change"
# Delivery from CodeCommit to EventBridge is best effort; each wait is bounded.
_EVENT_WAIT_S = 60.0
_SENDS = 3
# The rule also matches this custom source, which shows the rule is live before the batch call.
_CUSTOM_SOURCE = "com.example.repo-governance"
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_RULE_TEXT = json.dumps(
    {
        "Version": "2018-11-08",
        "DestinationReferences": ["refs/heads/release"],
        "Statements": [{"Type": "Approvers", "NumberOfApprovalsNeeded": 2}],
    },
    separators=(",", ":"),
)


def _as_utc(stamp: str) -> datetime:
    """Parse the event's ``Tue Nov 12 23:38:57 UTC 2019`` date form."""
    return datetime.strptime(stamp, "%a %b %d %H:%M:%S UTC %Y").replace(tzinfo=timezone.utc)


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget_s(ctx, cap_s: float, reserve_s: float) -> float:
    """A wait's timeout: ``cap_s`` cut to the time left less ``reserve_s``, at least half of it."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - reserve_s, left / 2)))


def _confirm_rule_matches(ctx, events, sqs, url: str, marker: str, tries: int = 18) -> bool:
    """Put custom events the rule also matches until one reaches the queue: the rule is live."""
    cap_s = 180.0
    timeout_s = _budget_s(ctx, cap_s, 120)
    deadline = time.monotonic() + timeout_s
    for _ in range(tries):
        if time.monotonic() > deadline:
            if timeout_s < cap_s:
                raise TimeoutError("the rule is not live: the run budget ended first; not graded")
            return False
        sent = events.put_events(
            Entries=[
                {
                    "Source": _CUSTOM_SOURCE,
                    "DetailType": _DETAIL_TYPE,
                    "Detail": json.dumps({"approvalRuleTemplateName": marker}),
                }
            ]
        )
        assert sent["FailedEntryCount"] == 0, f"PutEvents refused the liveness event: {sent!r}"
        got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5)
        for msg in got.get("Messages", []):
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
            if json.loads(msg["Body"]).get("source") == _CUSTOM_SOURCE:
                return True
    return False


def _wait_for(ctx, sqs, url: str, template: str, action: str, budget: float) -> dict | None:
    """Drain the queue until an event for ``template`` with detail.event ``action`` shows up."""
    timeout_s = _budget_s(ctx, budget, 60)
    stop = time.monotonic() + timeout_s
    while time.monotonic() < stop:
        batch = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5)
        for message in batch.get("Messages", []):
            sqs.delete_message(QueueUrl=url, ReceiptHandle=message["ReceiptHandle"])
            event = json.loads(message["Body"])
            d = event.get("detail", {})
            if d.get("approvalRuleTemplateName") == template and d.get("event") == action:
                return event
    if timeout_s < budget:
        raise TimeoutError(
            f"no {action} event for {template}: the run budget ended first; not graded"
        )
    return None


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:eventing",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """Batch-associating a template with two repositories and one missing name puts one event on
    the default bus carrying the template's digest, id, name, caller and dates, while the
    response reports the missing name as an error and only the real repositories gain the rule.
    """
    cc = ctx.client("codecommit")
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    base = ctx.unique_name("sim2real-xsvc-bat-")
    template = f"{base}-tpl"
    rule = ctx.unique_name("sim2real-xsvc-batr-")

    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-batq-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(
        _teardown(
            lambda: sqs.delete_queue(QueueUrl=url),
            "AWS.SimpleQueueService.NonExistentQueue",
            "QueueDoesNotExist",
        )
    )
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]
    rule_arn = events.put_rule(
        Name=rule,
        EventPattern=json.dumps(
            {
                "source": ["aws.codecommit", _CUSTOM_SOURCE],
                "detail-type": [_DETAIL_TYPE],
                "detail": {"approvalRuleTemplateName": [{"prefix": base}]},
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
                            "Sid": "RuleDelivers",
                            "Effect": "Allow",
                            "Principal": {"Service": "events.amazonaws.com"},
                            "Action": "sqs:SendMessage",
                            "Resource": arn,
                            "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
                        }
                    ],
                }
            )
        },
    )
    targets = events.put_targets(Rule=rule, Targets=[{"Id": "batch-events", "Arn": arn}])
    assert targets["FailedEntryCount"] == 0, f"target refused: {targets['FailedEntries']!r}"
    ctx.on_cleanup(
        _teardown(
            lambda: events.remove_targets(Rule=rule, Ids=["batch-events"]),
            "ResourceNotFoundException",
        )
    )

    tpl = cc.create_approval_rule_template(
        approvalRuleTemplateName=template, approvalRuleTemplateContent=_RULE_TEXT
    )["approvalRuleTemplate"]
    ctx.on_cleanup(
        _teardown(
            lambda: cc.delete_approval_rule_template(approvalRuleTemplateName=template),
            "ApprovalRuleTemplateDoesNotExistException",
        )
    )
    assert _UUID.fullmatch(tpl["approvalRuleTemplateId"]), (
        f"approvalRuleTemplateId {tpl['approvalRuleTemplateId']!r} is not a UUID"
    )
    assert re.match(rf"arn:aws:(iam|sts)::{re.escape(ctx.account)}:", tpl["lastModifiedUser"]), (
        f"lastModifiedUser {tpl['lastModifiedUser']!r} is not an IAM or STS ARN of this account"
    )

    assert _confirm_rule_matches(ctx, events, sqs, url, f"{base}-marker"), (
        "the rule never delivered a custom event to its queue"
    )

    repo_ids = {}
    for label in ("api", "web"):
        name = f"{base}-{label}"
        meta = cc.create_repository(repositoryName=name, tags={"sim2real": CHECK})
        ctx.on_cleanup(
            _teardown(
                lambda r=name: cc.delete_repository(repositoryName=r),
                "RepositoryDoesNotExistException",
            )
        )
        repo_ids[name] = meta["repositoryMetadata"]["repositoryId"]
        assert _UUID.fullmatch(repo_ids[name]), f"repositoryId {repo_ids[name]!r} is not a UUID"
    repos = sorted(repo_ids)
    missing = f"{base}-absent"

    # A deleted repository does not release its template at once, so the link is undone first.
    ctx.on_cleanup(
        _teardown(
            lambda: cc.batch_disassociate_approval_rule_template_from_repositories(
                approvalRuleTemplateName=template, repositoryNames=repos
            ),
            "ApprovalRuleTemplateDoesNotExistException",
        )
    )
    # Delivery is best effort: an unannounced batch is undone and sent again, at most _SENDS times.
    event = None
    for _ in range(_SENDS):
        out = cc.batch_associate_approval_rule_template_with_repositories(
            approvalRuleTemplateName=template, repositoryNames=[*repos, missing]
        )
        assert sorted(out["associatedRepositoryNames"]) == repos, (
            f"associated {out['associatedRepositoryNames']!r}, expected {repos!r}"
        )
        failed = {(e["repositoryName"], e["errorCode"]) for e in out["errors"]}
        assert failed == {(missing, "RepositoryDoesNotExistException")}, (
            f"batch errors were {out['errors']!r}"
        )
        event = _wait_for(
            ctx, sqs, url, template, "batchAssociateApprovalRuleTemplateWithRepositories",
            _EVENT_WAIT_S,
        )
        if event is not None:
            break
        cc.batch_disassociate_approval_rule_template_from_repositories(
            approvalRuleTemplateName=template, repositoryNames=repos
        )
    assert event is not None, f"no batch-associate event reached the queue in {_SENDS} sends"
    expected_arns = {f"arn:aws:codecommit:{ctx.region}:{ctx.account}:{r}" for r in repos}
    assert set(event["resources"]) == expected_arns and len(event["resources"]) == 2, (
        f"resources held {len(event['resources'])} ARN(s), not exactly the two associated repos"
    )
    detail = event["detail"]
    assert detail["repositories"] == repo_ids, (
        f"repositories map keys {sorted(detail['repositories'])!r}; expected each associated "
        f"repository name mapped to its id, {repos!r}"
    )
    assert detail["approvalRuleTemplateId"] == tpl["approvalRuleTemplateId"], (
        "the event names a template id other than the one the create returned"
    )
    digest = hashlib.sha256(_RULE_TEXT.encode()).hexdigest()
    assert detail["approvalRuleTemplateContentSha256"] == digest, (
        f"event digest {detail['approvalRuleTemplateContentSha256']!r}, expected {digest!r}"
    )
    assert detail["callerUserArn"] == tpl["lastModifiedUser"], (
        "callerUserArn is not the identity that created the template"
    )
    assert _as_utc(detail["creationDate"]) == tpl["creationDate"].replace(microsecond=0), (
        f"creationDate {detail['creationDate']!r} vs {tpl['creationDate']!r}"
    )
    assert _as_utc(detail["lastModifiedDate"]) == tpl["lastModifiedDate"].replace(
        microsecond=0
    ), f"lastModifiedDate {detail['lastModifiedDate']!r} vs {tpl['lastModifiedDate']!r}"

    for name in repos:
        listed = cc.list_associated_approval_rule_templates_for_repository(repositoryName=name)
        assert listed["approvalRuleTemplateNames"] == [template], (
            f"{name} lists templates {listed['approvalRuleTemplateNames']!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
