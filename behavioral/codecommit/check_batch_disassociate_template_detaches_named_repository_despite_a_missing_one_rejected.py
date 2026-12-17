"""batch-disassociate-template-detaches-named-repository-despite-a-missing-one-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-disassociate-template-detaches-named-repository-despite-a-missing-one-rejected"
GROUP = "approval-rules"
SERVICES = ["codecommit"]

_TEMPLATE_CONTENT = json.dumps({
    "Version": "2018-11-08",
    "DestinationReferences": ["refs/heads/main"],
    "Statements": [{"Type": "Approvers", "NumberOfApprovalsNeeded": 1}],
})


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _templates_on(cc, repo: str) -> set[str]:
    names: set[str] = set()
    token = None
    while True:
        kw = {"repositoryName": repo}
        if token:
            kw["nextToken"] = token
        page = cc.list_associated_approval_rule_templates_for_repository(**kw)
        names.update(page["approvalRuleTemplateNames"])
        token = page.get("nextToken")
        if not token:
            return names


def _repos_of(cc, template: str) -> set[str]:
    names: set[str] = set()
    token = None
    while True:
        kw = {"approvalRuleTemplateName": template}
        if token:
            kw["nextToken"] = token
        page = cc.list_repositories_for_approval_rule_template(**kw)
        names.update(page["repositoryNames"])
        token = page.get("nextToken")
        if not token:
            return names


def _open_pull_request(cc, repo: str) -> dict:
    """A pull request from a one-commit feature branch into main; returns it as created."""
    base = cc.put_file(repositoryName=repo, branchName="main", filePath="readme.md",
                       fileContent=b"base\n", commitMessage="base commit")
    cc.create_branch(repositoryName=repo, branchName="feature", commitId=base["commitId"])
    cc.put_file(repositoryName=repo, branchName="feature", filePath="change.md",
                fileContent=b"change\n", parentCommitId=base["commitId"],
                commitMessage="feature commit")
    return cc.create_pull_request(
        title="feature into main",
        targets=[{"repositoryName": repo, "sourceReference": "feature",
                  "destinationReference": "main"}],
    )["pullRequest"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A batch disassociation naming one associated repository and one that does not exist
    detaches the first and reports the second in errors; the other repository keeps the template.
    """
    cc = ctx.client("codecommit")
    template = ctx.unique_name("sim2real-behav-cctpl-")
    cc.create_approval_rule_template(approvalRuleTemplateName=template,
                                     approvalRuleTemplateContent=_TEMPLATE_CONTENT)
    ctx.on_cleanup(_teardown(
        lambda: cc.delete_approval_rule_template(approvalRuleTemplateName=template),
        "ApprovalRuleTemplateDoesNotExistException"))

    detached = ctx.unique_name("sim2real-behav-ccdet-")
    kept = ctx.unique_name("sim2real-behav-cckep-")
    for repo in (detached, kept):
        cc.create_repository(repositoryName=repo, tags={"sim2real": "batch-disassociate"})
        ctx.on_cleanup(_teardown(lambda r=repo: cc.delete_repository(repositoryName=r),
                                 "RepositoryDoesNotExistException"))
    missing = ctx.unique_name("sim2real-behav-ccnone-")

    assoc = cc.batch_associate_approval_rule_template_with_repositories(
        approvalRuleTemplateName=template, repositoryNames=[detached, kept])
    assert sorted(assoc["associatedRepositoryNames"]) == sorted([detached, kept]), (
        f"associated {len(assoc['associatedRepositoryNames'])} of 2 repositories, "
        f"errors {assoc['errors']!r}"
    )
    assert _repos_of(cc, template) == {detached, kept}, "the template lists other repositories"

    out = cc.batch_disassociate_approval_rule_template_from_repositories(
        approvalRuleTemplateName=template, repositoryNames=[detached, missing])
    assert out["disassociatedRepositoryNames"] == [detached], (
        f"disassociated {len(out['disassociatedRepositoryNames'])} name(s), expected only the "
        f"associated repository"
    )
    errors = [(e["repositoryName"], e["errorCode"], e["errorMessage"]) for e in out["errors"]]
    expected_error = (
        missing, "RepositoryDoesNotExistException",
        f"No repository with the name {missing} was found. Please specify a valid repository name",
    )
    assert errors == [expected_error], f"errors {errors!r}, expected {[expected_error]!r}"

    assert template not in _templates_on(cc, detached), (
        "the disassociated repository still lists the template"
    )
    assert template in _templates_on(cc, kept), "the repository left out lost the template"
    assert _repos_of(cc, template) == {kept}, "the template does not list only the kept repository"

    # A consequence at the destination: only the kept repository's new pull requests get the rule.
    on_detached = _open_pull_request(cc, detached)
    on_kept = _open_pull_request(cc, kept)
    assert on_detached["approvalRules"] == [], (
        f"a pull request in the detached repository got {len(on_detached['approvalRules'])} rule(s)"
    )
    origins = [r.get("originApprovalRuleTemplate", {}).get("approvalRuleTemplateName")
               for r in on_kept["approvalRules"]]
    assert origins == [template], (
        f"a pull request in the kept repository got rules from {len(origins)} template(s), "
        f"expected exactly the associated one"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
