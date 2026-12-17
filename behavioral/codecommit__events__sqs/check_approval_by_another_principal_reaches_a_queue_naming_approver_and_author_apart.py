"""approval-by-another-principal-reaches-a-queue-naming-approver-and-author-apart."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "approval-by-another-principal-reaches-a-queue-naming-approver-and-author-apart"
GROUP = "eventing"
SERVICES = ["codecommit", "events", "sqs"]

#: Bound on waiting for an event to reach the queue.
_EVENT_WAIT_S = 180.0
_SESSION = "reviewer"
_COMMIT = re.compile(r"[0-9a-f]{40}")
# A role and its inline policy are not usable at once; these codes answer until they are.
_NOT_YET = {"AccessDenied", "AccessDeniedException"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _once_usable(call, attempts: int = 10):
    """``call()``, retried with backoff while a new role or its policy is still propagating."""
    pause = 1.0
    for n in range(attempts):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _NOT_YET or n == attempts - 1:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    raise AssertionError("unreachable: the last attempt re-raises")


def _reviewer(ctx, repo_arn: str):
    """A role of this account allowed only to approve on one repository, assumed as a session."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-xsvc-ccappr-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    grant = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": [
                    "codecommit:UpdatePullRequestApprovalState",
                    "codecommit:GetPullRequest",
                ],
                "Resource": repo_arn,
            }
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="approve", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=role, PolicyName="approve"), "NoSuchEntity"
        )
    )
    role_arn = iam.get_role(RoleName=role)["Role"]["Arn"]
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        f"GetRole's Arn {role_arn!r} does not name this account's role"
    )
    keys = _once_usable(
        lambda: ctx.client("sts").assume_role(RoleArn=role_arn, RoleSessionName=_SESSION)
    )["Credentials"]
    creds = {
        "aws_access_key_id": keys["AccessKeyId"],
        "aws_secret_access_key": keys["SecretAccessKey"],
        "aws_session_token": keys["SessionToken"],
    }
    return role, ctx.client("codecommit", creds=creds), ctx.client("sts", creds=creds)


def _feed(ctx, sqs, events, repo_arn: str) -> str:
    """A queue fed by a rule matching every CodeCommit event that names one repository."""
    qname = ctx.unique_name("sim2real-xsvc-ccappr-q-")
    url = sqs.create_queue(QueueName=qname, tags={"sim2real": CHECK})["QueueUrl"]
    assert re.fullmatch(rf"https?://[^/]+/{ctx.account}/{re.escape(qname)}", url), (
        f"CreateQueue's QueueUrl {url!r} does not end in the account and queue name"
    )
    ctx.on_cleanup(
        _teardown(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue")
    )
    qarn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]
    assert re.fullmatch(
        rf"arn:[^:]+:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(qname)}", qarn
    ), f"QueueArn {qarn!r} does not name the queue"
    rule = ctx.unique_name("sim2real-xsvc-ccappr-r-")
    rarn = events.put_rule(
        Name=rule,
        EventPattern=json.dumps({"source": ["aws.codecommit"], "resources": [repo_arn]}),
        State="ENABLED",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["RuleArn"]
    assert re.fullmatch(
        rf"arn:[^:]+:events:{re.escape(ctx.region)}:{ctx.account}:rule/{re.escape(rule)}", rarn
    ), f"PutRule's RuleArn {rarn!r} does not name the rule"
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule), "ResourceNotFoundException"))
    statement = {
        "Effect": "Allow",
        "Principal": {"Service": "events.amazonaws.com"},
        "Action": "sqs:SendMessage",
        "Resource": qarn,
        "Condition": {"ArnEquals": {"aws:SourceArn": rarn}},
    }
    sqs.set_queue_attributes(
        QueueUrl=url,
        Attributes={"Policy": json.dumps({"Version": "2012-10-17", "Statement": [statement]})},
    )
    put = events.put_targets(Rule=rule, Targets=[{"Id": "inbox", "Arn": qarn}])
    assert put["FailedEntryCount"] == 0, f"the queue target failed: {put.get('FailedEntries')!r}"
    ctx.on_cleanup(
        _teardown(
            lambda: events.remove_targets(Rule=rule, Ids=["inbox"]), "ResourceNotFoundException"
        )
    )
    return url


def _take(sqs, url: str, box: list) -> None:
    """Receive once (short long-poll) and keep the event bodies, deleting the messages."""
    r = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
    for m in r.get("Messages", []):
        box.append(json.loads(m["Body"]))
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])


def _kinds(box: list) -> list:
    return [e.get("detail", {}).get("event") for e in box]


def _rule_live(cc, sqs, url: str, repo: str, commit: str, box: list) -> None:
    """Branch off until a branch event is delivered, since a new rule matches only after a while."""
    for k in range(8):
        branch = f"live-{k}"
        cc.create_branch(repositoryName=repo, branchName=branch, commitId=commit)
        until = time.monotonic() + 20.0
        while time.monotonic() < until:
            _take(sqs, url, box)
            if any(e.get("detail", {}).get("referenceName") == branch for e in box):
                return
    raise AssertionError(f"no branch event reached the queue; received {_kinds(box)!r}")


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:data-plane",
    "concern:eventing",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """When one principal approves another's pull request, pullRequestApprovalStateChanged names the
    approving session as callerUserArn and the pull request's creator as author, two different ARNs.

    Reference: https://docs.aws.amazon.com/codecommit/latest/userguide/monitoring-events.html
    """
    cc = ctx.client("codecommit")
    events = ctx.client("events")
    sqs = ctx.client("sqs")

    repo = ctx.unique_name("sim2real-xsvc-ccappr-")
    meta = cc.create_repository(repositoryName=repo, tags={"sim2real": CHECK})[
        "repositoryMetadata"
    ]
    ctx.on_cleanup(
        _teardown(
            lambda: cc.delete_repository(repositoryName=repo), "RepositoryDoesNotExistException"
        )
    )
    assert re.fullmatch(
        rf"arn:[^:]+:codecommit:{re.escape(ctx.region)}:{ctx.account}:{re.escape(repo)}",
        meta["Arn"],
    ), f"CreateRepository's Arn {meta['Arn']!r} does not name the repository"
    url = _feed(ctx, sqs, events, meta["Arn"])
    role, as_reviewer, reviewer_sts = _reviewer(ctx, meta["Arn"])
    reviewer_arn = reviewer_sts.get_caller_identity()["Arn"]
    creator_arn = ctx.client("sts").get_caller_identity()["Arn"]
    assert re.fullmatch(
        rf"arn:[^:]+:sts::{ctx.account}:assumed-role/{re.escape(role)}/{_SESSION}", reviewer_arn
    ), (
        "the assumed session's ARN does not name the role and session it was assumed as"
    )

    root = cc.put_file(
        repositoryName=repo,
        branchName="main",
        filePath="r.txt",
        fileContent=b"root\n",
        commitMessage="root",
    )["commitId"]
    assert _COMMIT.fullmatch(root), f"PutFile's commitId {root!r} is not a 40-hex object id"
    box: list = []
    _rule_live(cc, sqs, url, repo, root, box)
    cc.create_branch(repositoryName=repo, branchName="change", commitId=root)
    change = cc.put_file(
        repositoryName=repo,
        branchName="change",
        filePath="c.txt",
        fileContent=b"change\n",
        parentCommitId=root,
        commitMessage="change",
    )["commitId"]
    assert _COMMIT.fullmatch(change) and change != root, (
        f"the second commit's id {change!r} is not a new 40-hex object id"
    )
    pr = cc.create_pull_request(
        title="approve from another principal",
        targets=[
            {"repositoryName": repo, "sourceReference": "change", "destinationReference": "main"}
        ],
    )["pullRequest"]
    pr_id = pr["pullRequestId"]
    assert re.fullmatch(r"[1-9][0-9]*", pr_id), f"pullRequestId {pr_id!r} is not a decimal id"
    assert re.fullmatch(r"[0-9a-f]{64}", pr["revisionId"]), (
        f"revisionId {pr['revisionId']!r} is not a 64-hex revision id"
    )
    assert pr["authorArn"] == creator_arn, "CreatePullRequest's authorArn is not the caller"

    # The pull request's own creation event is the baseline: its caller and author coincide.
    stop = time.monotonic() + _EVENT_WAIT_S
    while "pullRequestCreated" not in _kinds(box):
        if time.monotonic() > stop:
            raise AssertionError(f"pullRequestCreated never arrived; got {_kinds(box)!r}")
        _take(sqs, url, box)

    _once_usable(
        lambda: as_reviewer.update_pull_request_approval_state(
            pullRequestId=pr_id, revisionId=pr["revisionId"], approvalState="APPROVE"
        )
    )
    states = cc.get_pull_request_approval_states(
        pullRequestId=pr_id, revisionId=pr["revisionId"]
    )["approvals"]
    assert [(a["userArn"], a["approvalState"]) for a in states] == [(reviewer_arn, "APPROVE")], (
        f"GetPullRequestApprovalStates lists {len(states)} approvals with states "
        f"{[a['approvalState'] for a in states]!r}; expected one APPROVE by the reviewer session"
    )

    stop = time.monotonic() + _EVENT_WAIT_S
    while "pullRequestApprovalStateChanged" not in _kinds(box):
        if time.monotonic() > stop:
            raise AssertionError(f"no pullRequestApprovalStateChanged; got {_kinds(box)!r}")
        _take(sqs, url, box)
    ev = next(e for e in box if e["detail"].get("event") == "pullRequestApprovalStateChanged")
    d = ev["detail"]

    assert ev["detail-type"] == "CodeCommit Pull Request State Change", (
        f"detail-type is {ev['detail-type']!r}"
    )
    assert d["pullRequestId"] == pr_id, f"pullRequestId is {d['pullRequestId']!r}"
    assert d["callerUserArn"] == reviewer_arn, (
        "callerUserArn is not the approving session's ARN"
        + ("; it names the pull request's creator" if d["callerUserArn"] == creator_arn else "")
    )
    assert d["author"] == pr["authorArn"], (
        "author is not the pull request's authorArn"
        + ("; it names the approver" if d["author"] == reviewer_arn else "")
    )
    assert d["callerUserArn"] != d["author"], "callerUserArn and author are the same ARN"
    assert d["approvalStatus"] == "APPROVE", f"approvalStatus is {d['approvalStatus']!r}"
    created = next(e for e in box if e["detail"].get("event") == "pullRequestCreated")["detail"]
    assert created["callerUserArn"] == created["author"] == pr["authorArn"], (
        "the creation event does not name the creator as both caller and author"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
