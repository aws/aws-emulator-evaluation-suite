"""source-branch-push-reaches-a-queue-with-the-pull-request-state-at-the-update."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "source-branch-push-reaches-a-queue-with-the-pull-request-state-at-the-update"
GROUP = "eventing"
SERVICES = ["codecommit", "events", "sqs"]

#: Bound on any one wait for an event, or for the pull request to follow its source branch.
_WAIT_S = 180.0
_COMMIT = re.compile(r"[0-9a-f]{40}")
_REVISION = re.compile(r"[0-9a-f]{64}")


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


def _subscribe(ctx, sqs, events, repo_arn: str) -> str:
    """A queue fed by a rule matching every CodeCommit event about one repository."""
    qname = ctx.unique_name("sim2real-xsvc-ccsrc-q-")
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
    rule = ctx.unique_name("sim2real-xsvc-ccsrc-r-")
    pattern = {"source": ["aws.codecommit"], "resources": [repo_arn]}
    rarn = events.put_rule(
        Name=rule,
        EventPattern=json.dumps(pattern),
        State="ENABLED",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["RuleArn"]
    assert re.fullmatch(
        rf"arn:[^:]+:events:{re.escape(ctx.region)}:{ctx.account}:rule/{re.escape(rule)}", rarn
    ), f"PutRule's RuleArn {rarn!r} does not name the rule"
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule), "ResourceNotFoundException"))
    grant = {
        "Effect": "Allow",
        "Principal": {"Service": "events.amazonaws.com"},
        "Action": "sqs:SendMessage",
        "Resource": qarn,
        "Condition": {"ArnEquals": {"aws:SourceArn": rarn}},
    }
    sqs.set_queue_attributes(
        QueueUrl=url,
        Attributes={"Policy": json.dumps({"Version": "2012-10-17", "Statement": [grant]})},
    )
    res = events.put_targets(Rule=rule, Targets=[{"Id": "sink", "Arn": qarn}])
    assert res["FailedEntryCount"] == 0, f"PutTargets refused the queue: {res.get('FailedEntries')!r}"
    ctx.on_cleanup(
        _teardown(lambda: events.remove_targets(Rule=rule, Ids=["sink"]), "ResourceNotFoundException")
    )
    return url


def _pull(sqs, url: str, into: list) -> None:
    """Move whatever one short receive returns from the queue into ``into``."""
    resp = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
    for m in resp.get("Messages", []):
        into.append(json.loads(m["Body"]))
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])


def _detail_events(into: list) -> list:
    return [e.get("detail", {}).get("event") for e in into]


def _wait_delivering(cc, sqs, url: str, repo: str, commit: str, into: list) -> None:
    """A new rule matches only after a short while: branch off until a branch event arrives."""
    for n in range(8):
        probe = f"probe-{n}"
        cc.create_branch(repositoryName=repo, branchName=probe, commitId=commit)
        stop = time.monotonic() + 20.0
        while time.monotonic() < stop:
            _pull(sqs, url, into)
            if any(e.get("detail", {}).get("referenceName") == probe for e in into):
                return
    raise AssertionError(f"no probe branch event was delivered; received {_detail_events(into)!r}")


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:data-plane",
    "concern:eventing",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A push to an open pull request's source branch emits pullRequestSourceBranchUpdated carrying
    the new source tip, both full refs, the destination tip, the id, status and revision it then has.

    Reference: https://docs.aws.amazon.com/codecommit/latest/userguide/monitoring-events.html
    """
    cc = ctx.client("codecommit")
    events = ctx.client("events")
    sqs = ctx.client("sqs")

    repo = ctx.unique_name("sim2real-xsvc-ccsrc-")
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
    url = _subscribe(ctx, sqs, events, meta["Arn"])

    base = cc.put_file(
        repositoryName=repo,
        branchName="main",
        filePath="base.txt",
        fileContent=b"base\n",
        commitMessage="base",
    )["commitId"]
    inbox: list = []
    _wait_delivering(cc, sqs, url, repo, base, inbox)

    cc.create_branch(repositoryName=repo, branchName="topic", commitId=base)
    topic_one = cc.put_file(
        repositoryName=repo,
        branchName="topic",
        filePath="topic.txt",
        fileContent=b"one\n",
        parentCommitId=base,
        commitMessage="topic one",
    )["commitId"]
    # The destination moves past the merge base, so its tip is distinguishable from it.
    main_tip = cc.put_file(
        repositoryName=repo,
        branchName="main",
        filePath="main.txt",
        fileContent=b"main\n",
        parentCommitId=base,
        commitMessage="main moves on",
    )["commitId"]

    pr = cc.create_pull_request(
        title="source update observed",
        description="the source branch advances once",
        targets=[
            {"repositoryName": repo, "sourceReference": "topic", "destinationReference": "main"}
        ],
    )["pullRequest"]
    pr_id = pr["pullRequestId"]
    opened_revision = pr["revisionId"]
    assert re.fullmatch(r"[1-9][0-9]*", pr_id), f"pullRequestId {pr_id!r} is not a decimal id"
    assert _REVISION.fullmatch(opened_revision), (
        f"revisionId {opened_revision!r} is not a 64-hex revision id"
    )

    topic_two = cc.put_file(
        repositoryName=repo,
        branchName="topic",
        filePath="topic.txt",
        fileContent=b"two\n",
        parentCommitId=topic_one,
        commitMessage="topic two",
    )["commitId"]
    commits = [base, topic_one, main_tip, topic_two]
    assert all(_COMMIT.fullmatch(c) for c in commits), (
        f"PutFile's commit ids {commits!r} are not all 40-hex object ids"
    )
    assert len(set(commits)) == 4, f"PutFile returned repeated commit ids {commits!r}"

    # The pull request follows its source branch asynchronously; read it once it has.
    stop = time.monotonic() + _WAIT_S
    while True:
        now = cc.get_pull_request(pullRequestId=pr_id)["pullRequest"]
        if now["pullRequestTargets"][0]["sourceCommit"] == topic_two:
            break
        if time.monotonic() > stop:
            raise AssertionError(
                f"GetPullRequest still names source {now['pullRequestTargets'][0]['sourceCommit']!r}"
                f" after {_WAIT_S}s, expected {topic_two!r}"
            )
        time.sleep(2)
    target = now["pullRequestTargets"][0]
    assert _REVISION.fullmatch(now["revisionId"]), (
        f"revisionId after the push {now['revisionId']!r} is not a 64-hex revision id"
    )
    assert now["revisionId"] != opened_revision, "the source push left the revision unchanged"

    stop = time.monotonic() + _WAIT_S
    while "pullRequestSourceBranchUpdated" not in _detail_events(inbox):
        if time.monotonic() > stop:
            raise AssertionError(
                f"no pullRequestSourceBranchUpdated in {_WAIT_S}s; got {_detail_events(inbox)!r}"
            )
        _pull(sqs, url, inbox)
    ev = next(e for e in inbox if e["detail"].get("event") == "pullRequestSourceBranchUpdated")
    d = ev["detail"]

    assert ev["detail-type"] == "CodeCommit Pull Request State Change", (
        f"detail-type is {ev['detail-type']!r}"
    )
    assert ev["resources"] == [meta["Arn"]], f"resources are {ev['resources']!r}"
    assert d["pullRequestId"] == pr_id, f"pullRequestId is {d['pullRequestId']!r}, expected {pr_id!r}"
    assert d["sourceCommit"] == topic_two, (
        f"sourceCommit is {d['sourceCommit']!r}; the new source tip is {topic_two!r}, "
        f"the one before the push {topic_one!r}"
    )
    assert d["sourceReference"] == "refs/heads/topic" == target["sourceReference"], (
        f"sourceReference is {d['sourceReference']!r}; GetPullRequest names "
        f"{target['sourceReference']!r}"
    )
    assert d["destinationReference"] == "refs/heads/main" == target["destinationReference"], (
        f"destinationReference is {d['destinationReference']!r}; GetPullRequest names "
        f"{target['destinationReference']!r}"
    )
    assert d["destinationCommit"] == main_tip == target["destinationCommit"], (
        f"destinationCommit is {d['destinationCommit']!r}; the destination tip is {main_tip!r} "
        f"and the merge base {base!r}"
    )
    assert d["pullRequestStatus"] == "Open", (
        f"pullRequestStatus is {d['pullRequestStatus']!r}, expected 'Open'"
    )
    assert d["revisionId"] == now["revisionId"], (
        "the event's revisionId is not the revision GetPullRequest reports after the push"
    )
    assert d["isMerged"] == "False", f"isMerged is {d['isMerged']!r}, expected 'False'"
    assert d["repositoryNames"] == [repo], f"repositoryNames is {d['repositoryNames']!r}"
    assert d["title"] == pr["title"], f"title is {d['title']!r}"
    assert d["author"] == pr["authorArn"], "the event's author is not the pull request's authorArn"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
