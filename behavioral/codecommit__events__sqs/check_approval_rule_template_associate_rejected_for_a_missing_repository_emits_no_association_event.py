"""approval-rule-template-associate-rejected-for-a-missing-repository-emits-no-association-event."""
from __future__ import annotations

import json
import re
import time
from collections import Counter

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "approval-rule-template-associate-rejected-for-a-missing-repository-emits-no-association-event"
GROUP = "eventing"
SERVICES = ["codecommit", "events", "sqs"]

_KIND = "CodeCommit Approval Rule Template Change"
_JOINED = "approvalRuleTemplateAssociatedWithRepository"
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
    "axis:rejection",
    "cap:c2",
    "concern:eventing",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """Associating a template with a repository that does not exist is refused with
    RepositoryDoesNotExistException and emits no association event, while the same template
    associated with a real repository emits one naming only that repository.
    """
    cc = ctx.client("codecommit")
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    root = ctx.unique_name("sim2real-xsvc-artr-")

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
    assert _ID_SHAPE.fullmatch(meta["repositoryId"]), "repositoryId is not a lowercase UUID"
    absent = f"{root}-none"

    name = f"{root}-t"
    _make_template(cc, ctx, name)

    try:
        cc.associate_approval_rule_template_with_repository(
            approvalRuleTemplateName=name, repositoryName=absent
        )
    except ClientError as exc:
        err = exc.response["Error"]
        got = (err["Code"], err.get("Message", ""))
    else:
        raise AssertionError("associating the template with a missing repository succeeded")
    assert got == ("RepositoryDoesNotExistException", f"{absent} for {ctx.account}"), (
        f"the refusal was {got!r}"
    )

    # The positive control: the same template and call with only the repository made real.
    sent = time.monotonic()
    cc.associate_approval_rule_template_with_repository(
        approvalRuleTemplateName=name, repositoryName=repo
    )
    ctx.on_cleanup(
        _teardown(
            lambda: cc.disassociate_approval_rule_template_from_repository(
                approvalRuleTemplateName=name, repositoryName=repo
            ),
            "RepositoryDoesNotExistException",
            "ApprovalRuleTemplateDoesNotExistException",
        )
    )
    joined = _await(sqs, url, seen, name, _JOINED, 120.0)
    assert joined is not None, f"no {_JOINED} event arrived for the real repository"
    latency = time.monotonic() - sent
    assert joined["detail"]["repositories"] == {repo: meta["repositoryId"]}, (
        f"the control event mapped {sorted(joined['detail']['repositories'])!r}, expected only "
        "the real repository"
    )

    # Hold for three times the control's own delivery time: a refused call's event would trail it.
    deadline = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < deadline:
        seen.extend(_drain(sqs, url))
        time.sleep(1)
    stray = [
        e["detail"].get("event")
        for e in seen
        if e["detail"].get("approvalRuleTemplateName") == name
        and absent in json.dumps(e["detail"].get("repositories", {}))
    ]
    assert stray == [], f"{len(stray)} event(s) named the missing repository: {stray!r}"
    kinds = Counter(
        e["detail"].get("event") for e in seen if e["detail"].get("approvalRuleTemplateName") == name
    )
    assert kinds == Counter({"approvalRuleTemplateCreated": 1, _JOINED: 1}), (
        f"events for the template were {dict(kinds)!r}, expected one creation and one association"
    )

    linked: list[str] = []
    token = None
    for _ in range(20):
        kw = {"approvalRuleTemplateName": name, **({"nextToken": token} if token else {})}
        page = cc.list_repositories_for_approval_rule_template(**kw)
        linked.extend(page["repositoryNames"])
        token = page.get("nextToken")
        if not token:
            break
    assert linked == [repo], f"the template is associated with {linked!r}, expected only {repo!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
