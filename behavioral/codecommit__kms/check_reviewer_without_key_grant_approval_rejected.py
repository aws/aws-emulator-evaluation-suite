"""reviewer-without-key-grant-approval-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "reviewer-without-key-grant-approval-rejected"
GROUP = "pull-requests"
SERVICES = ["codecommit", "kms"]


def _refusal_of(call) -> tuple:
    """Code and message ``call`` is refused with; a success raises naming what it returned."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"no refusal: the call returned {out!r}")


def _with_backoff(call, retry_codes: tuple, label: str):
    """Ten bounded attempts of ``call`` while IAM changes reach the service."""
    gap = 1.0
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in retry_codes or attempt == 9:
                raise AssertionError(f"{label}: {exc.response['Error']!r}") from exc
        time.sleep(gap)
        gap = min(gap * 2, 15.0)
    raise AssertionError(f"{label}: never attempted")


def _ignore(missing: str, undo):
    def wrapped() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != missing:
                raise
    return wrapped


def _delete_and_confirm(cc, name: str) -> None:
    """Remove the repository; poll until it is not found so the key is retired after it."""
    _ignore("RepositoryDoesNotExistException", lambda: cc.delete_repository(repositoryName=name))()
    for _ in range(30):
        try:
            cc.get_repository(repositoryName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "RepositoryDoesNotExistException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"{name} is still readable after deletion")


def _states(cc, pr_id: str, rev: str) -> list:
    got = cc.get_pull_request_approval_states(pullRequestId=pr_id, revisionId=rev)["approvals"]
    return sorted((a["userArn"], a["approvalState"]) for a in got)


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A reviewer allowed to approve but not to use the repository's customer managed key is
    refused the approval and none is recorded; once its policy allows the key, the same call lands.

    Reference: https://docs.aws.amazon.com/codecommit/latest/userguide/encryption.html
    """
    kms = ctx.client("kms")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    cc = ctx.client("codecommit")

    key_arn = kms.create_key(
        Description="sim2real key for an approval grant",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    assert re.fullmatch(rf"arn:[^:]+:kms:{re.escape(ctx.region)}:{ctx.account}:key/[0-9a-f-]{{36}}",
                        key_arn), f"CreateKey returned ARN {key_arn!r}"
    ctx.on_cleanup(_ignore(
        "NotFoundException", lambda: kms.schedule_key_deletion(KeyId=key_arn, PendingWindowInDays=7),
    ))

    repo = ctx.unique_name("sim2real-xsvc-ccappr-")
    ctx.on_cleanup(lambda: _delete_and_confirm(cc, repo))
    meta = cc.create_repository(repositoryName=repo, tags={"sim2real": CHECK},
                                kmsKeyId=key_arn)["repositoryMetadata"]
    repo_arn = meta["Arn"]
    assert re.fullmatch(rf"arn:[^:]+:codecommit:{re.escape(ctx.region)}:{ctx.account}:{re.escape(repo)}",
                        repo_arn), f"the new repository's ARN is {repo_arn!r}"
    assert meta.get("kmsKeyId") == key_arn, (
        f"CreateRepository reports key {meta.get('kmsKeyId')!r}, not the customer managed key passed"
    )
    first = cc.put_file(repositoryName=repo, branchName="main", filePath="VERSION",
                        fileContent=b"1\n", commitMessage="v1")["commitId"]
    cc.create_branch(repositoryName=repo, branchName="bump", commitId=first)
    cc.put_file(repositoryName=repo, branchName="bump", parentCommitId=first, filePath="VERSION",
                fileContent=b"2\n", commitMessage="v2")
    pr = cc.create_pull_request(
        title="bump version",
        targets=[{"repositoryName": repo, "sourceReference": "bump", "destinationReference": "main"}],
    )["pullRequest"]
    pr_id, rev = pr["pullRequestId"], pr["revisionId"]
    assert re.fullmatch(r"[0-9]+", pr_id), f"pull request id {pr_id!r} is not numeric"
    assert re.fullmatch(r"[0-9a-f]{64}", rev), f"revision id {rev!r} is not 64 hex characters"

    role = ctx.unique_name("sim2real-xsvc-ccappr-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole",
    }]}
    iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_ignore("NoSuchEntity", lambda: iam.delete_role(RoleName=role)))
    approve_only = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["codecommit:UpdatePullRequestApprovalState", "codecommit:ListPullRequests"],
        "Resource": repo_arn,
    }]}
    iam.put_role_policy(RoleName=role, PolicyName="approve", PolicyDocument=json.dumps(approve_only))
    ctx.on_cleanup(_ignore(
        "NoSuchEntity", lambda: iam.delete_role_policy(RoleName=role, PolicyName="approve"),
    ))
    session = _with_backoff(
        lambda: sts.assume_role(RoleArn=f"arn:aws:iam::{ctx.account}:role/{role}",
                                RoleSessionName="approver")["Credentials"],
        ("AccessDenied",), "assuming the approver role",
    )
    creds = {
        "aws_access_key_id": session["AccessKeyId"],
        "aws_secret_access_key": session["SecretAccessKey"],
        "aws_session_token": session["SessionToken"],
    }
    approver_arn = ctx.client("sts", creds=creds).get_caller_identity()["Arn"]
    assert re.fullmatch(rf"arn:[^:]+:sts::{ctx.account}:assumed-role/{re.escape(role)}/approver",
                        approver_arn), f"the approver session is {approver_arn!r}"
    approver = ctx.client("codecommit", creds=creds)

    # The role's CodeCommit grant is live before the refusal is read: it lists the open request.
    listed = _with_backoff(lambda: approver.list_pull_requests(repositoryName=repo),
                           ("AccessDeniedException", "UnrecognizedClientException"),
                           "ListPullRequests as the approver")
    assert pr_id in listed["pullRequestIds"], (
        f"the approver lists {listed['pullRequestIds']!r}, missing the open pull request"
    )

    def _approve():
        return approver.update_pull_request_approval_state(
            pullRequestId=pr_id, revisionId=rev, approvalState="APPROVE")

    got = _refusal_of(_approve)
    want = ("EncryptionKeyAccessDeniedException",
            f"AWS CodeCommit is not authorized to access the KMS key {key_arn}")
    assert got == want, f"approving without the key grant answered {got!r}, expected {want!r}"
    unchanged = _states(cc, pr_id, rev)
    assert unchanged == [], f"a refused approval was recorded: {unchanged!r}"

    key_use = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*", "kms:GenerateDataKey*",
                   "kms:DescribeKey"],
        "Resource": key_arn,
    }]}
    iam.put_role_policy(RoleName=role, PolicyName="key", PolicyDocument=json.dumps(key_use))
    ctx.on_cleanup(_ignore("NoSuchEntity", lambda: iam.delete_role_policy(RoleName=role, PolicyName="key")))
    _with_backoff(_approve, ("EncryptionKeyAccessDeniedException",), "approving after the key grant")
    recorded = _states(cc, pr_id, rev)
    assert recorded == [(approver_arn, "APPROVE")], (
        f"after the granted approval the states are {recorded!r}; expected the approver alone"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
