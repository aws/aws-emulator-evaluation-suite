"""approval-rule-template-delete-event-carries-the-unassociated-template-with-an-empty-repository-map."""
from __future__ import annotations

import json
import re
import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "approval-rule-template-delete-event-carries-the-unassociated-template-with-an-empty-repository-map"
GROUP = "eventing"
SERVICES = ["codecommit", "events", "sqs"]

_KIND = "CodeCommit Approval Rule Template Change"
_FIELDS = {
    "approvalRuleTemplateId",
    "approvalRuleTemplateName",
    "approvalRuleTemplateContentSha256",
    "creationDate",
    "lastModifiedDate",
    "callerUserArn",
    "event",
    "repositories",
}
_RULE_BODY = {
    "Version": "2018-11-08",
    "DestinationReferences": ["refs/heads/main"],
    "Statements": [{"Type": "Approvers", "NumberOfApprovalsNeeded": 1}],
}
_ID_SHAPE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return go


def _drop_rule(events, rule: str) -> None:
    events.remove_targets(Rule=rule, Ids=["inbox"])
    events.delete_rule(Name=rule)


def _drain(sqs, url: str) -> list[dict]:
    """Every event body now on the queue, deleted as it is read."""
    out = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
    got = []
    for m in out.get("Messages", []):
        got.append(json.loads(m["Body"]))
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return got


def _await(sqs, url: str, seen: list[dict], name: str, kind: str, budget_s: float):
    """The first ``kind`` event for template ``name``, or None once ``budget_s`` runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        for e in seen:
            if e["detail"].get("approvalRuleTemplateName") == name and e["detail"].get("event") == kind:
                return e
        if time.monotonic() > deadline:
            return None
        seen.extend(_drain(sqs, url))
        time.sleep(1)


def _stamp(text: str) -> datetime:
    """An event date such as ``Tue Nov 12 23:03:06 UTC 2019`` as an aware datetime."""
    return datetime.strptime(text, "%a %b %d %H:%M:%S UTC %Y").replace(tzinfo=timezone.utc)


def _make_template(cc, ctx, name: str) -> dict:
    made = cc.create_approval_rule_template(
        approvalRuleTemplateName=name,
        approvalRuleTemplateContent=json.dumps(_RULE_BODY),
    )["approvalRuleTemplate"]
    ctx.on_cleanup(
        _teardown(
            lambda n=name: cc.delete_approval_rule_template(approvalRuleTemplateName=n),
            "ApprovalRuleTemplateDoesNotExistException",
        )
    )
    return made


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:eventing",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """Deleting a template no repository uses emits a template change event from aws.codecommit
    naming that template's id, digest, dates and caller with an empty `repositories` object and
    no resources; afterwards the template reads as ApprovalRuleTemplateDoesNotExistException.
    """
    cc = ctx.client("codecommit")
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    root = ctx.unique_name("sim2real-xsvc-artd-")

    url = sqs.create_queue(QueueName=root, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(
        _teardown(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue")
    )
    assert re.fullmatch(rf"https?://[^/]+/{ctx.account}/{re.escape(root)}", url), (
        f"queue URL has an unexpected form ({len(url)} chars)"
    )
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]
    assert re.fullmatch(
        rf"arn:[^:]+:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(root)}", queue_arn
    ), f"queue ARN has an unexpected form ({len(queue_arn)} chars)"
    rule_arn = events.put_rule(
        Name=root,
        EventPattern=json.dumps(
            {
                "source": ["aws.codecommit"],
                "detail-type": [_KIND],
                "detail": {"approvalRuleTemplateName": [{"prefix": root}]},
            }
        ),
        State="ENABLED",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: _drop_rule(events, root), "ResourceNotFoundException"))
    assert re.fullmatch(
        rf"arn:[^:]+:events:{re.escape(ctx.region)}:{ctx.account}:rule/{re.escape(root)}", rule_arn
    ), f"rule ARN has an unexpected form ({len(rule_arn)} chars)"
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
    put = events.put_targets(Rule=root, Targets=[{"Id": "inbox", "Arn": queue_arn}])
    assert put["FailedEntryCount"] == 0, f"the rule refused the queue target: {put['FailedEntries']!r}"

    seen: list[dict] = []
    # A new rule matches only once it has propagated: a fresh template's created event proves it.
    live = None
    for attempt in range(5):
        probe = f"{root}-p{attempt}"
        _make_template(cc, ctx, probe)
        live = _await(sqs, url, seen, probe, "approvalRuleTemplateCreated", 30.0)
        if live is not None:
            break
    assert live is not None, "no template created event reached the queue after 5 probe templates"

    name = f"{root}-t"
    _make_template(cc, ctx, name)
    tpl = cc.get_approval_rule_template(approvalRuleTemplateName=name)["approvalRuleTemplate"]
    tpl_id = tpl["approvalRuleTemplateId"]
    assert _ID_SHAPE.fullmatch(tpl_id), "template id is not a lowercase UUID"

    gone = cc.delete_approval_rule_template(approvalRuleTemplateName=name)
    assert gone["approvalRuleTemplateId"] == tpl_id, "the delete answered another template id"

    ev = _await(sqs, url, seen, name, "approvalRuleTemplateDeleted", 120.0)
    assert ev is not None, "no approvalRuleTemplateDeleted event reached the queue"
    d = ev["detail"]
    assert ev["detail-type"] == _KIND, f"detail-type was {ev['detail-type']!r}"
    assert ev["source"] == "aws.codecommit", f"source was {ev['source']!r}"
    assert ev["account"] == ctx.account, "the event carries another account"
    assert ev["region"] == ctx.region, f"event region was {ev['region']!r}"
    assert ev["resources"] == [], f"resources held {len(ev['resources'])} entries, expected none"
    missing = _FIELDS - set(d)
    assert not missing, f"detail lacks {sorted(missing)!r}; it has {sorted(d)!r}"
    assert d["repositories"] == {}, (
        f"repositories was {d['repositories']!r}, expected an empty object for an unused template"
    )
    assert d["approvalRuleTemplateId"] == tpl_id, "the deleted event names another template id"
    assert d["approvalRuleTemplateContentSha256"] == tpl["ruleContentSha256"], (
        f"digest {d['approvalRuleTemplateContentSha256']!r} vs {tpl['ruleContentSha256']!r}"
    )
    assert d["callerUserArn"] == tpl["lastModifiedUser"], "the deleted event names another caller"
    assert _stamp(d["creationDate"]) == tpl["creationDate"].replace(microsecond=0), (
        f"creationDate {d['creationDate']!r} vs {tpl['creationDate']!r}"
    )
    assert _stamp(d["lastModifiedDate"]) == tpl["lastModifiedDate"].replace(microsecond=0), (
        f"lastModifiedDate {d['lastModifiedDate']!r} vs {tpl['lastModifiedDate']!r}"
    )

    try:
        after = cc.get_approval_rule_template(approvalRuleTemplateName=name)
    except ClientError as exc:
        err = exc.response["Error"]
        got = (err["Code"], err.get("Message", ""))
    else:
        raise AssertionError(f"the deleted template still reads back: {after!r}")
    assert got == (
        "ApprovalRuleTemplateDoesNotExistException",
        "No approval rule template exists in this AWS Region with the following name: "
        f"{name}. Make sure that you are signed in to the AWS Region where you created the "
        "rule, and then try again.",
    ), f"reading the deleted template gave {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
