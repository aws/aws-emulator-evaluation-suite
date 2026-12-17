"""fast-forward-merge-records-the-merging-role-not-the-author."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fast-forward-merge-records-the-merging-role-not-the-author"
GROUP = "pull-requests"
SERVICES = ["codecommit"]

_HEX40 = re.compile(r"[0-9a-f]{40}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _arn_kind(arn: str) -> str:
    """An ARN reduced to its service and resource type, so a message names no identity."""
    parts = arn.split(":", 5)
    if len(parts) < 6:
        return f"<not an ARN, {len(arn)} chars>"
    return f"{parts[2]}:{parts[5].split('/')[0]}"


def _merger_role(ctx, iam, repo_arn: str) -> dict:
    """A role this account may assume that can only fast-forward merge pull requests in one repo."""
    role = ctx.unique_name("sim2real-behav-ccmerge-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    created = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                              Tags=[{"Key": "sim2real", "Value": "ff-merge-by-role"}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    allow = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "codecommit:MergePullRequestByFastForward",
        "Resource": repo_arn}]}
    iam.put_role_policy(RoleName=role, PolicyName="merge-only", PolicyDocument=json.dumps(allow))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="merge-only"), "NoSuchEntity"))
    return created["Role"]


def _assume(sts, role_arn: str, session: str) -> dict:
    """AssumeRole, retried while the new role's trust policy propagates."""
    for attempt in range(10):
        try:
            return sts.assume_role(RoleArn=role_arn, RoleSessionName=session)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    raise AssertionError("unreachable")


def _merge_as_role(cc_role, repo: str, pr_id: str, source: str) -> dict:
    """The role's merge, retried only while its inline policy has not yet taken effect."""
    for attempt in range(10):
        try:
            return cc_role.merge_pull_request_by_fast_forward(
                pullRequestId=pr_id, repositoryName=repo, sourceCommitId=source)
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            retry = code in ("AccessDeniedException", "UnrecognizedClientException")
            if not retry or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    raise AssertionError("unreachable")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A fast-forward merge by a role closes the pull request, records the role session as
    mergedBy while authorArn stays the creator, and moves the destination to the source tip.
    """
    cc = ctx.client("codecommit")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    repo = ctx.unique_name("sim2real-behav-ccffm-")
    meta = cc.create_repository(repositoryName=repo, tags={"sim2real": "ff-merge-by-role"})
    ctx.on_cleanup(_teardown(lambda: cc.delete_repository(repositoryName=repo),
                             "RepositoryDoesNotExistException"))
    repo_arn = meta["repositoryMetadata"]["Arn"]

    base = cc.put_file(repositoryName=repo, branchName="main", filePath="base.txt",
                       fileContent=b"base\n", commitMessage="base")
    assert _HEX40.fullmatch(base["commitId"]), "the base commit id is not 40 hex digits"
    cc.create_branch(repositoryName=repo, branchName="topic", commitId=base["commitId"])
    topic = cc.put_file(repositoryName=repo, branchName="topic", filePath="topic.txt",
                        fileContent=b"topic\n", parentCommitId=base["commitId"],
                        commitMessage="topic work")
    assert _HEX40.fullmatch(topic["commitId"]), "the topic commit id is not 40 hex digits"
    assert topic["commitId"] != base["commitId"], "the topic commit repeats the base commit id"
    creator = sts.get_caller_identity()["Arn"]
    acct = re.escape(ctx.account)
    caller_form = rf"arn:[^:]+:(iam::{acct}:user/.+|sts::{acct}:assumed-role/[^/]+/.+)"
    assert re.fullmatch(caller_form, creator), (
        f"the caller is a {_arn_kind(creator)} identity, not one of this account's"
    )
    pr = cc.create_pull_request(
        title="topic into main",
        targets=[{"repositoryName": repo, "sourceReference": "topic",
                  "destinationReference": "main"}],
    )["pullRequest"]
    pr_id = pr["pullRequestId"]
    assert re.fullmatch(r"[0-9]+", pr_id), f"pullRequestId {pr_id!r} is not a decimal string"

    role = _merger_role(ctx, iam, repo_arn)
    assumed = _assume(sts, role["Arn"], "sim2real-merger")
    creds = assumed["Credentials"]
    merger = assumed["AssumedRoleUser"]["Arn"]
    role_name = re.escape(role["RoleName"])
    session_form = rf"arn:[^:]+:sts::{acct}:assumed-role/{role_name}/sim2real-merger"
    assert re.fullmatch(session_form, merger), (
        f"the assumed session is a {_arn_kind(merger)} identity, not the role's merger session"
    )
    cc_role = ctx.client("codecommit", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })
    assert merger != creator, "the role session and the creator resolved to the same identity"

    _merge_as_role(cc_role, repo, pr_id, topic["commitId"])

    got = cc.get_pull_request(pullRequestId=pr_id)["pullRequest"]
    assert got["pullRequestStatus"] == "CLOSED", (
        f"after the merge the pull request is {got['pullRequestStatus']!r}, expected CLOSED"
    )
    assert got["authorArn"] == creator, (
        f"authorArn changed to a {_arn_kind(got['authorArn'])} identity other than the creator"
    )
    target = got["pullRequestTargets"][0]
    merged = target["mergeMetadata"]
    assert merged["isMerged"] is True, f"mergeMetadata.isMerged is {merged.get('isMerged')!r}"
    assert merged["mergeOption"] == "FAST_FORWARD_MERGE", (
        f"mergeMetadata.mergeOption is {merged.get('mergeOption')!r}"
    )
    by = merged.get("mergedBy", "")
    assert by == merger, (
        f"mergedBy is a {_arn_kind(by)} identity "
        f"{'equal to the creator' if by == creator else 'other than the merging role session'}, "
        f"expected the role session ({_arn_kind(merger)})"
    )
    assert merged["mergeCommitId"] == topic["commitId"], (
        "a fast-forward merge must record the source tip as its merge commit"
    )
    tip = cc.get_branch(repositoryName=repo, branchName="main")["branch"]["commitId"]
    assert tip == topic["commitId"], "main was not advanced to the source tip"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
