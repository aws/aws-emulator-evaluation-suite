"""approve-then-revoke-reach-a-queue-as-approval-status-approve-and-revoke."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "approve-then-revoke-reach-a-queue-as-approval-status-approve-and-revoke"
GROUP = "eventing"
SERVICES = ["codecommit", "events", "sqs"]

#: Bound on each wait: an event's arrival, or the approval list settling.
_BOUND_S = 180.0
_STATE_EVENT = "pullRequestApprovalStateChanged"
# Answers while a role just created, or its inline policy, has not reached every endpoint.
_PROPAGATING = {"AccessDenied", "AccessDeniedException"}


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


def _retry_propagation(call, tries: int = 10):
    """Run ``call``; while IAM still propagates, back off and run it again, a bounded number of times."""
    wait = 1.0
    for i in range(tries):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _PROPAGATING or i == tries - 1:
                raise
        time.sleep(wait)
        wait = min(2 * wait, 16.0)
    raise AssertionError("the final try re-raises, so this is never reached")


def _second_principal(ctx, repo_arn: str):
    """Clients for a session of a new role that may approve on one repository and nothing else."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-ccrev-")
    iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                        "Action": "sts:AssumeRole",
                    }
                ],
            }
        ),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=name,
        PolicyName="review",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": "codecommit:UpdatePullRequestApprovalState",
                        "Resource": repo_arn,
                    }
                ],
            }
        ),
    )
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="review"), "NoSuchEntity")
    )
    arn = iam.get_role(RoleName=name)["Role"]["Arn"]
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"GetRole's Arn {arn!r} does not name this account's role"
    )
    got = _retry_propagation(
        lambda: ctx.client("sts").assume_role(RoleArn=arn, RoleSessionName="second-reviewer")
    )["Credentials"]
    creds = {
        "aws_access_key_id": got["AccessKeyId"],
        "aws_secret_access_key": got["SecretAccessKey"],
        "aws_session_token": got["SessionToken"],
    }
    identity = ctx.client("sts", creds=creds).get_caller_identity()["Arn"]
    assert re.fullmatch(
        rf"arn:[^:]+:sts::{ctx.account}:assumed-role/{re.escape(name)}/second-reviewer", identity
    ), f"the session's caller ARN {identity!r} does not name the role and session assumed"
    return ctx.client("codecommit", creds=creds), identity


def _queue_on_rule(ctx, sqs, events, repo_arn: str) -> str:
    """Wire a new queue to a new default-bus rule for every event about one repository."""
    qname = ctx.unique_name("sim2real-xsvc-ccrev-q-")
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
    rule = ctx.unique_name("sim2real-xsvc-ccrev-r-")
    rarn = events.put_rule(
        Name=rule,
        EventPattern=json.dumps(
            {
                "source": ["aws.codecommit"],
                "resources": [repo_arn],
            }
        ),
        State="ENABLED",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["RuleArn"]
    assert re.fullmatch(
        rf"arn:[^:]+:events:{re.escape(ctx.region)}:{ctx.account}:rule/{re.escape(rule)}", rarn
    ), f"PutRule's RuleArn {rarn!r} does not name the rule"
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule), "ResourceNotFoundException"))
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
                            "Resource": qarn,
                            "Condition": {"ArnEquals": {"aws:SourceArn": rarn}},
                        }
                    ],
                }
            )
        },
    )
    tgt = events.put_targets(Rule=rule, Targets=[{"Id": "approvals", "Arn": qarn}])
    assert tgt["FailedEntryCount"] == 0, f"the queue was not added: {tgt.get('FailedEntries')!r}"
    ctx.on_cleanup(
        _teardown(
            lambda: events.remove_targets(Rule=rule, Ids=["approvals"]),
            "ResourceNotFoundException",
        )
    )
    return url


def _gather_until(sqs, url: str, seen: list, enough, label: str) -> None:
    """Receive into ``seen`` until ``enough(seen)``; a bounded wait that raises naming ``label``."""
    stop = time.monotonic() + _BOUND_S
    while not enough(seen):
        if time.monotonic() > stop:
            got = [(e["detail"].get("event"), e["detail"].get("approvalStatus")) for e in seen]
            raise AssertionError(f"{label} within {_BOUND_S}s did not happen; received {got!r}")
        out = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
        for m in out.get("Messages", []):
            seen.append(json.loads(m["Body"]))
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])


def _warm(cc, sqs, url: str, repo: str, commit: str, seen: list) -> None:
    """A new rule matches only after a short while; create branches until one is delivered."""
    for n in range(8):
        ref = f"warm-{n}"
        cc.create_branch(repositoryName=repo, branchName=ref, commitId=commit)
        until = time.monotonic() + 20.0
        while time.monotonic() < until:
            out = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
            for m in out.get("Messages", []):
                seen.append(json.loads(m["Body"]))
                sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
            if any(e["detail"].get("referenceName") == ref for e in seen):
                return
    raise AssertionError("no warm-up branch event was ever delivered to the queue")


def _statuses(seen: list) -> set:
    return {e["detail"].get("approvalStatus") for e in seen if e["detail"].get("event") == _STATE_EVENT}


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:data-plane",
    "concern:eventing",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A reviewer's approval and its revocation each emit pullRequestApprovalStateChanged, with
    approvalStatus APPROVE and then REVOKE, and the revocation leaves no approval on the revision.

    Reference: https://docs.aws.amazon.com/codecommit/latest/userguide/monitoring-events.html
    Reference: https://docs.aws.amazon.com/codecommit/latest/userguide/how-to-review-pull-request.html
    """
    cc = ctx.client("codecommit")
    events = ctx.client("events")
    sqs = ctx.client("sqs")

    repo = ctx.unique_name("sim2real-xsvc-ccrev-")
    arn = cc.create_repository(repositoryName=repo, tags={"sim2real": CHECK})[
        "repositoryMetadata"
    ]["Arn"]
    ctx.on_cleanup(
        _teardown(
            lambda: cc.delete_repository(repositoryName=repo), "RepositoryDoesNotExistException"
        )
    )
    assert re.fullmatch(
        rf"arn:[^:]+:codecommit:{re.escape(ctx.region)}:{ctx.account}:{re.escape(repo)}", arn
    ), f"CreateRepository's Arn {arn!r} does not name the repository"
    url = _queue_on_rule(ctx, sqs, events, arn)
    reviewer, reviewer_arn = _second_principal(ctx, arn)

    first = cc.put_file(
        repositoryName=repo,
        branchName="main",
        filePath="x.txt",
        fileContent=b"x\n",
        commitMessage="x",
    )["commitId"]
    assert re.fullmatch(r"[0-9a-f]{40}", first), f"PutFile's commitId {first!r} is not 40-hex"
    seen: list = []
    _warm(cc, sqs, url, repo, first, seen)
    cc.create_branch(repositoryName=repo, branchName="work", commitId=first)
    cc.put_file(
        repositoryName=repo,
        branchName="work",
        filePath="y.txt",
        fileContent=b"y\n",
        parentCommitId=first,
        commitMessage="y",
    )
    pr = cc.create_pull_request(
        title="approved then revoked",
        targets=[{"repositoryName": repo, "sourceReference": "work", "destinationReference": "main"}],
    )["pullRequest"]
    pr_id, rev = pr["pullRequestId"], pr["revisionId"]
    assert re.fullmatch(r"[1-9][0-9]*", pr_id), f"pullRequestId {pr_id!r} is not a decimal id"
    assert re.fullmatch(r"[0-9a-f]{64}", rev), f"revisionId {rev!r} is not a 64-hex revision id"

    _gather_until(
        sqs,
        url,
        seen,
        lambda s: any(e["detail"].get("event") == "pullRequestCreated" for e in s),
        "the pull request's creation event",
    )

    _retry_propagation(
        lambda: reviewer.update_pull_request_approval_state(
            pullRequestId=pr_id, revisionId=rev, approvalState="APPROVE"
        )
    )
    _gather_until(sqs, url, seen, lambda s: "APPROVE" in _statuses(s), "the APPROVE event")

    reviewer.update_pull_request_approval_state(
        pullRequestId=pr_id, revisionId=rev, approvalState="REVOKE"
    )
    _gather_until(sqs, url, seen, lambda s: "REVOKE" in _statuses(s), "the REVOKE event")

    left = cc.get_pull_request_approval_states(pullRequestId=pr_id, revisionId=rev)["approvals"]
    approving = [a for a in left if a["approvalState"] == "APPROVE"]
    assert approving == [], (
        f"{len(approving)} approval(s) remain on the revision after REVOKE; expected none"
    )

    changes = [e["detail"] for e in seen if e["detail"].get("event") == _STATE_EVENT]
    assert _statuses(seen) == {"APPROVE", "REVOKE"}, (
        f"approvalStatus values delivered are {sorted(_statuses(seen))!r}, "
        f"expected exactly APPROVE and REVOKE"
    )
    for d in changes:
        assert d["pullRequestId"] == pr_id, f"an approval event names pull request {d['pullRequestId']!r}"
        assert d["revisionId"] == rev, "an approval event names another revision"
        assert d["callerUserArn"] == reviewer_arn, "an approval event's caller is not the reviewer"
        assert d["author"] == pr["authorArn"], "an approval event's author is not the creator"
        assert d["pullRequestStatus"] == "Open", (
            f"an approval event reports pullRequestStatus {d['pullRequestStatus']!r}, expected 'Open'"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
