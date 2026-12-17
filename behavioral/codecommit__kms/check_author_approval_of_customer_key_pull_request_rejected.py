"""author-approval-of-customer-key-pull-request-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "author-approval-of-customer-key-pull-request-rejected"
GROUP = "pull-requests"
SERVICES = ["codecommit", "kms"]

_SELF_APPROVAL = (
    "The approval cannot be applied because the user approving the pull request matches the user "
    "who created the pull request. You cannot approve a pull request that you created."
)


def _code_and_message(call) -> tuple:
    """The refusal ``call`` raises; an accepted call is itself a failure."""
    try:
        returned = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was accepted and returned {returned!r}")


def _propagated(call, codes: tuple, what: str):
    """Repeat ``call`` while IAM changes settle (one of ``codes``), at most ten times."""
    delay = 1.0
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes or attempt == 9:
                raise AssertionError(f"{what} failed: {exc.response['Error']!r}") from exc
        time.sleep(delay)
        delay = min(delay * 2, 15.0)
    raise AssertionError(f"{what}: not attempted")


def _tolerate(missing: str, undo):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != missing:
                raise
    return run_undo


def _repository_gone(cc, name: str) -> None:
    """Delete the repository and confirm it reads as absent before its key is scheduled away."""
    _tolerate("RepositoryDoesNotExistException", lambda: cc.delete_repository(repositoryName=name))()
    for _ in range(30):
        try:
            cc.get_repository(repositoryName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "RepositoryDoesNotExistException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"repository {name} survived its delete")


def _approvals(cc, pr_id: str, revision: str) -> list:
    rows = cc.get_pull_request_approval_states(pullRequestId=pr_id, revisionId=revision)["approvals"]
    return sorted((r["userArn"], r["approvalState"]) for r in rows)


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """In a repository under a customer managed key, the pull request's author cannot approve it,
    while a second principal allowed the key approves and is the only approval recorded.

    Reference: https://docs.aws.amazon.com/codecommit/latest/userguide/how-to-review-pull-request.html
    """
    kms = ctx.client("kms")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    cc = ctx.client("codecommit")

    key_arn = kms.create_key(
        Description="sim2real key for a reviewed repository",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    assert re.fullmatch(rf"arn:[^:]+:kms:{re.escape(ctx.region)}:{ctx.account}:key/[0-9a-f-]{{36}}",
                        key_arn), f"CreateKey returned ARN {key_arn!r}"
    ctx.on_cleanup(_tolerate(
        "NotFoundException", lambda: kms.schedule_key_deletion(KeyId=key_arn, PendingWindowInDays=7),
    ))

    repo = ctx.unique_name("sim2real-xsvc-ccreview-")
    ctx.on_cleanup(lambda: _repository_gone(cc, repo))
    created = cc.create_repository(repositoryName=repo, tags={"sim2real": CHECK},
                                   kmsKeyId=key_arn)["repositoryMetadata"]
    repo_arn = created["Arn"]
    assert re.fullmatch(rf"arn:[^:]+:codecommit:{re.escape(ctx.region)}:{ctx.account}:{re.escape(repo)}",
                        repo_arn), f"CreateRepository returned ARN {repo_arn!r}"
    assert created.get("kmsKeyId") == key_arn, (
        f"the repository is bound to key {created.get('kmsKeyId')!r}, expected the key it was created with"
    )
    base = cc.put_file(repositoryName=repo, branchName="main", filePath="app.cfg",
                       fileContent=b"mode=old\n", commitMessage="baseline")["commitId"]
    cc.create_branch(repositoryName=repo, branchName="change", commitId=base)
    cc.put_file(repositoryName=repo, branchName="change", parentCommitId=base, filePath="app.cfg",
                fileContent=b"mode=new\n", commitMessage="proposed change")
    pr = cc.create_pull_request(
        title="switch mode",
        targets=[{"repositoryName": repo, "sourceReference": "change", "destinationReference": "main"}],
    )["pullRequest"]
    pr_id, revision = pr["pullRequestId"], pr["revisionId"]
    assert re.fullmatch(r"[0-9]+", pr_id), f"pull request id {pr_id!r} is not numeric"
    assert re.fullmatch(r"[0-9a-f]{64}", revision), f"revision id {revision!r} is not a sha256 hex"

    got = _code_and_message(lambda: cc.update_pull_request_approval_state(
        pullRequestId=pr_id, revisionId=revision, approvalState="APPROVE"))
    want = ("PullRequestCannotBeApprovedByAuthorException", _SELF_APPROVAL)
    assert got == want, f"the author's own approval answered {got!r}, expected {want!r}"
    after_refusal = _approvals(cc, pr_id, revision)
    assert after_refusal == [], f"a refused self-approval left approvals {after_refusal!r}"

    reviewer = ctx.unique_name("sim2real-xsvc-ccrev-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole",
    }]}
    iam.create_role(RoleName=reviewer, AssumeRolePolicyDocument=json.dumps(trust),
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_tolerate("NoSuchEntity", lambda: iam.delete_role(RoleName=reviewer)))
    review_policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow",
         "Action": ["codecommit:GetPullRequest", "codecommit:UpdatePullRequestApprovalState"],
         "Resource": repo_arn},
        {"Effect": "Allow",
         "Action": ["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*", "kms:GenerateDataKey*",
                    "kms:DescribeKey"],
         "Resource": key_arn},
    ]}
    iam.put_role_policy(RoleName=reviewer, PolicyName="review", PolicyDocument=json.dumps(review_policy))
    ctx.on_cleanup(_tolerate(
        "NoSuchEntity", lambda: iam.delete_role_policy(RoleName=reviewer, PolicyName="review"),
    ))
    session = _propagated(
        lambda: sts.assume_role(RoleArn=f"arn:aws:iam::{ctx.account}:role/{reviewer}",
                                RoleSessionName="reviewer")["Credentials"],
        ("AccessDenied",), "assuming the reviewer role",
    )
    creds = {
        "aws_access_key_id": session["AccessKeyId"],
        "aws_secret_access_key": session["SecretAccessKey"],
        "aws_session_token": session["SessionToken"],
    }
    reviewer_arn = ctx.client("sts", creds=creds).get_caller_identity()["Arn"]
    assert re.fullmatch(rf"arn:[^:]+:sts::{ctx.account}:assumed-role/{re.escape(reviewer)}/reviewer",
                        reviewer_arn), f"the reviewer session is {reviewer_arn!r}"
    as_reviewer = ctx.client("codecommit", creds=creds)

    seen = _propagated(lambda: as_reviewer.get_pull_request(pullRequestId=pr_id),
                       ("AccessDeniedException", "EncryptionKeyAccessDeniedException",
                        "UnrecognizedClientException"),
                       "GetPullRequest as the reviewer")["pullRequest"]
    assert seen["revisionId"] == revision, (
        f"the reviewer sees revision {seen['revisionId']!r}, the author created {revision!r}"
    )
    as_reviewer.update_pull_request_approval_state(
        pullRequestId=pr_id, revisionId=revision, approvalState="APPROVE")
    approved = _approvals(cc, pr_id, revision)
    assert approved == [(reviewer_arn, "APPROVE")], (
        f"after the reviewer approved, approvals are {approved!r}; expected only the reviewer"
    )

    again = _code_and_message(lambda: cc.update_pull_request_approval_state(
        pullRequestId=pr_id, revisionId=revision, approvalState="APPROVE"))
    assert again == want, f"the author's approval beside a reviewer's answered {again!r}"
    final = _approvals(cc, pr_id, revision)
    assert final == approved, f"the second refusal changed approvals to {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
