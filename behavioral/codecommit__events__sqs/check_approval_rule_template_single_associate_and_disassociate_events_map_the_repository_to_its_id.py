"""approval-rule-template-single-associate-and-disassociate-events-map-the-repository-to-its-id."""
from __future__ import annotations

import json
import re
import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "approval-rule-template-single-associate-and-disassociate-events-map-the-repository-to-its-id"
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


def _listed(cc, repo: str) -> list[str]:
    """Every template name the repository lists as associated, across pages."""
    names: list[str] = []
    token = None
    for _ in range(20):
        kw = {"repositoryName": repo, **({"nextToken": token} if token else {})}
        page = cc.list_associated_approval_rule_templates_for_repository(**kw)
        names.extend(page["approvalRuleTemplateNames"])
        token = page.get("nextToken")
        if not token:
            break
    return names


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
    """Associating a template with one repository, then disassociating it, each emits a template
    change event naming the repository in `resources` and mapping its name to its id in
    `repositories`, with the template's id, digest, dates and caller; the read-back then lists none.
    """
    cc = ctx.client("codecommit")
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    root = ctx.unique_name("sim2real-xsvc-arta-")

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

    repo = f"{root}-repo"
    meta = cc.create_repository(repositoryName=repo, tags={"sim2real": CHECK})["repositoryMetadata"]
    ctx.on_cleanup(lambda: cc.delete_repository(repositoryName=repo))
    repo_id = meta["repositoryId"]
    assert _ID_SHAPE.fullmatch(repo_id), f"repositoryId {repo_id!r} is not a lowercase UUID"
    repo_arn = meta["Arn"]
    partition = queue_arn.split(":")[1]
    assert repo_arn == f"arn:{partition}:codecommit:{ctx.region}:{ctx.account}:{repo}", (
        f"repository ARN has an unexpected form ({len(repo_arn)} chars)"
    )

    name = f"{root}-t"
    _make_template(cc, ctx, name)
    tpl = cc.get_approval_rule_template(approvalRuleTemplateName=name)["approvalRuleTemplate"]
    assert _ID_SHAPE.fullmatch(tpl["approvalRuleTemplateId"]), "template id is not a lowercase UUID"

    cc.associate_approval_rule_template_with_repository(
        approvalRuleTemplateName=name, repositoryName=repo
    )
    joined = _await(sqs, url, seen, name, "approvalRuleTemplateAssociatedWithRepository", 120.0)
    assert joined is not None, "no approvalRuleTemplateAssociatedWithRepository event arrived"
    held = _listed(cc, repo)
    assert name in held, f"the repository does not list the associated template: {held!r}"

    cc.disassociate_approval_rule_template_from_repository(
        approvalRuleTemplateName=name, repositoryName=repo
    )
    left = _await(sqs, url, seen, name, "approvalRuleTemplateDisassociatedFromRepository", 120.0)
    assert left is not None, "no approvalRuleTemplateDisassociatedFromRepository event arrived"

    for label, ev in (("associate", joined), ("disassociate", left)):
        d = ev["detail"]
        assert ev["detail-type"] == _KIND, f"{label} detail-type was {ev['detail-type']!r}"
        assert ev["source"] == "aws.codecommit", f"{label} source was {ev['source']!r}"
        assert ev["account"] == ctx.account, f"{label} event carries another account"
        assert ev["region"] == ctx.region, f"{label} event region was {ev['region']!r}"
        assert ev["resources"] == [repo_arn], (
            f"{label} resources held {len(ev['resources'])} entries, expected only the repository ARN"
        )
        missing = _FIELDS - set(d)
        assert not missing, f"{label} detail lacks {sorted(missing)!r}; it has {sorted(d)!r}"
        assert d["repositories"] == {repo: repo_id}, (
            f"{label} repositories map had keys {sorted(d['repositories'])!r}, expected the one "
            "repository mapped to its id"
        )
        assert d["approvalRuleTemplateId"] == tpl["approvalRuleTemplateId"], (
            f"{label} event names another template id"
        )
        assert d["approvalRuleTemplateContentSha256"] == tpl["ruleContentSha256"], (
            f"{label} digest {d['approvalRuleTemplateContentSha256']!r} vs "
            f"{tpl['ruleContentSha256']!r}"
        )
        assert d["callerUserArn"] == tpl["lastModifiedUser"], f"{label} caller is another principal"
        assert _stamp(d["creationDate"]) == tpl["creationDate"].replace(microsecond=0), (
            f"{label} creationDate {d['creationDate']!r} vs {tpl['creationDate']!r}"
        )
        assert _stamp(d["lastModifiedDate"]) == tpl["lastModifiedDate"].replace(microsecond=0), (
            f"{label} lastModifiedDate {d['lastModifiedDate']!r} vs {tpl['lastModifiedDate']!r}"
        )

    names = _listed(cc, repo)
    assert name not in names, f"the repository still lists the template after disassociation: {names!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
