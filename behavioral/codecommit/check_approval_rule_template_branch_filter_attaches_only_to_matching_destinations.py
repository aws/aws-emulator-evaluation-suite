"""approval-rule-template-branch-filter-attaches-only-to-matching-destinations."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "approval-rule-template-branch-filter-attaches-only-to-matching-destinations"
GROUP = "approval-rules"
SERVICES = ["codecommit"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _open_pr(ctx, cc, repo: str, destination: str) -> str:
    made = cc.create_pull_request(
        title=f"feature into {destination}",
        targets=[{"repositoryName": repo, "sourceReference": "feature", "destinationReference": destination}],
        clientRequestToken=ctx.unique_name("sim2real-tplfilter-"),
    )
    return made["pullRequest"]["pullRequestId"]


def _template_rules(cc, pr_id: str, template: str) -> tuple[list, list]:
    """(rule names from ``template``, every rule name) on the pull request."""
    rules = cc.get_pull_request(pullRequestId=pr_id)["pullRequest"].get("approvalRules", [])
    mine = [r["approvalRuleName"] for r in rules
            if (r.get("originApprovalRuleTemplate") or {}).get("approvalRuleTemplateName") == template]
    return mine, [r["approvalRuleName"] for r in rules]


def _unsatisfied(cc, pr_id: str) -> list:
    revision = cc.get_pull_request(pullRequestId=pr_id)["pullRequest"]["revisionId"]
    evaluation = cc.evaluate_pull_request_approval_rules(pullRequestId=pr_id, revisionId=revision)["evaluation"]
    return sorted(evaluation.get("approvalRulesNotSatisfied", []))


@tags("axis:happy-path", "cap:c7", "concern:representation", "plane:data", "dp:api")
def run(ctx) -> None:
    """A template whose DestinationReferences name refs/heads/main and refs/heads/release/* adds its
    rule only to pull requests into main or a release/ branch; pull requests into other branches,
    including one that shares the prefix without the slash, get no rule and nothing to satisfy.

    Reference: https://docs.aws.amazon.com/codecommit/latest/userguide/how-to-create-template.html
    """
    cc = ctx.client("codecommit")
    repo = ctx.unique_name("sim2real-tplfilter-")
    cc.create_repository(repositoryName=repo, tags={"sim2real": "tpl-branch-filter"})
    ctx.on_cleanup(lambda: cc.delete_repository(repositoryName=repo))

    root = cc.create_commit(
        repositoryName=repo, branchName="main",
        putFiles=[{"filePath": "app.cfg", "fileContent": b"mode=stable\n"}],
    )["commitId"]
    for branch in ("release/v1", "releases", "develop", "feature"):
        cc.create_branch(repositoryName=repo, branchName=branch, commitId=root)
    cc.create_commit(
        repositoryName=repo, branchName="feature", parentCommitId=root,
        putFiles=[{"filePath": "app.cfg", "fileContent": b"mode=preview\n"}],
    )

    template = ctx.unique_name("sim2real-tplfilter-")
    content = {
        "Version": "2018-11-08",
        "DestinationReferences": ["refs/heads/main", "refs/heads/release/*"],
        "Statements": [{"Type": "Approvers", "NumberOfApprovalsNeeded": 1}],
    }
    cc.create_approval_rule_template(
        approvalRuleTemplateName=template, approvalRuleTemplateContent=json.dumps(content)
    )
    ctx.on_cleanup(lambda: cc.delete_approval_rule_template(approvalRuleTemplateName=template))
    cc.associate_approval_rule_template_with_repository(
        approvalRuleTemplateName=template, repositoryName=repo
    )
    ctx.on_cleanup(_teardown(
        lambda: cc.disassociate_approval_rule_template_from_repository(
            approvalRuleTemplateName=template, repositoryName=repo),
        "ApprovalRuleTemplateDoesNotExistException", "RepositoryDoesNotExistException",
    ))

    matching = {dest: _open_pr(ctx, cc, repo, dest) for dest in ("main", "release/v1")}
    other = {dest: _open_pr(ctx, cc, repo, dest) for dest in ("develop", "releases")}

    for dest, pr_id in matching.items():
        mine, every = _template_rules(cc, pr_id, template)
        assert len(mine) == 1 and every == mine, (
            f"the pull request into {dest!r} carries rules {every!r}, expected exactly one from the template"
        )
        unsatisfied = _unsatisfied(cc, pr_id)
        assert unsatisfied == mine, (
            f"the pull request into {dest!r} evaluates {unsatisfied!r} as unsatisfied, expected {mine!r}"
        )

    for dest, pr_id in other.items():
        mine, every = _template_rules(cc, pr_id, template)
        assert every == [], f"the pull request into {dest!r} carries rules {every!r}, expected none"
        unsatisfied = _unsatisfied(cc, pr_id)
        assert unsatisfied == [], (
            f"the pull request into {dest!r} evaluates {unsatisfied!r} as unsatisfied, expected nothing"
        )

    listed: set = set()
    token = None
    for _ in range(20):
        page = cc.list_associated_approval_rule_templates_for_repository(
            repositoryName=repo, **({"nextToken": token} if token else {})
        )
        listed.update(page.get("approvalRuleTemplateNames", []))
        token = page.get("nextToken")
        if not token:
            break
    assert template in listed, f"the template is not listed as associated with the repository: {sorted(listed)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
