"""branch-merges-publish-the-destination-head-to-a-branch-scoped-trigger."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "branch-merges-publish-the-destination-head-to-a-branch-scoped-trigger"
GROUP = "eventing"
SERVICES = ["codecommit", "sns", "sqs"]

_LABEL = "trigger-merge"
_WAIT_S = 150.0
_COMMIT = r"[0-9a-f]{40}"
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; it returns quietly only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _shaped(value, pattern: str, what: str) -> str:
    """``value`` once it fully matches ``pattern``, the form AWS documents for ``what``."""
    assert isinstance(value, str) and re.fullmatch(pattern, value), (
        f"{what} should match {pattern!r}, got {value!r}"
    )
    return value


def _arn(ctx, service: str) -> str:
    """The escaped ARN prefix of ``service`` in this run's Region and account."""
    return rf"arn:[^:]+:{service}:{re.escape(ctx.region)}:{ctx.account}"


def _changes(sqs, queue_url: str) -> list:
    """(trigger, ref, commit) for every reference in the records received now."""
    got = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10,
                              WaitTimeSeconds=2).get("Messages") or []
    out = []
    for message in got:
        sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=message["ReceiptHandle"])
        for record in json.loads(message["Body"])["Records"]:
            out.extend((record["eventTriggerName"], ref.get("ref"), ref.get("commit"))
                       for ref in record["codecommit"]["references"])
    return out


@tags("axis:happy-path", "cap:c1", "concern:eventing", "concern:data-plane", "plane:data",
      "dp:api")
def run(ctx) -> None:
    """A fast-forward and a squash merge into main each publish an updateReference record naming
    main at the head the merge reported, and a trigger scoped to main publishes nothing for the
    commits made on the source branch.

    Reference: https://docs.aws.amazon.com/codecommit/latest/userguide/how-to-notify-sns.html
    """
    cc = ctx.client("codecommit")
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    topic_name = ctx.unique_name("sim2real-xsvc-mgt-")
    topic_arn = sns.create_topic(Name=topic_name,
                                 Tags=[{"Key": "sim2real", "Value": _LABEL}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))
    _shaped(topic_arn, rf"{_arn(ctx, 'sns')}:{re.escape(topic_name)}", "the topic ARN")
    queue_name = ctx.unique_name("sim2real-xsvc-mgq-")
    queue_url = sqs.create_queue(QueueName=queue_name, tags={"sim2real": _LABEL})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=queue_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    _shaped(queue_url, rf"https?://[^/]+/{ctx.account}/{re.escape(queue_name)}",
            "the queue URL")
    queue_arn = _shaped(
        sqs.get_queue_attributes(QueueUrl=queue_url,
                                 AttributeNames=["QueueArn"])["Attributes"]["QueueArn"],
        rf"{_arn(ctx, 'sqs')}:{re.escape(queue_name)}", "the queue ARN")
    sqs.set_queue_attributes(QueueUrl=queue_url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": queue_arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}}}],
    })})
    subscription = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn,
                                 Attributes={"RawMessageDelivery": "true"},
                                 ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=subscription),
                             "NotFound"))
    _shaped(subscription, rf"{re.escape(topic_arn)}:{_UUID}", "the subscription ARN")

    repo = ctx.unique_name("sim2real-xsvc-mgr-")
    cc.create_repository(repositoryName=repo, tags={"sim2real": _LABEL})
    ctx.on_cleanup(_teardown(lambda: cc.delete_repository(repositoryName=repo),
                             "RepositoryDoesNotExistException"))
    root = cc.put_file(repositoryName=repo, branchName="main", filePath="root.txt",
                       fileContent=b"root\n", commitMessage="root")["commitId"]
    _shaped(root, _COMMIT, "the root commit id")
    cc.create_branch(repositoryName=repo, branchName="side", commitId=root)

    trigger = {"name": ctx.unique_name("sim2real-xsvc-mgn-"), "destinationArn": topic_arn,
               "branches": ["main"], "events": ["updateReference"]}
    cc.put_repository_triggers(repositoryName=repo, triggers=[trigger])
    ctx.on_cleanup(_teardown(lambda: cc.put_repository_triggers(repositoryName=repo,
                                                                triggers=[]),
                             "RepositoryDoesNotExistException"))

    side_one = cc.put_file(repositoryName=repo, branchName="side", filePath="one.txt",
                           fileContent=b"one\n", parentCommitId=root,
                           commitMessage="one")["commitId"]
    _shaped(side_one, _COMMIT, "the first side commit id")
    assert side_one != root, f"the first side commit should be new, it reuses {root!r}"
    ff_head = cc.merge_branches_by_fast_forward(
        repositoryName=repo, sourceCommitSpecifier="side",
        destinationCommitSpecifier="main", targetBranch="main")["commitId"]
    _shaped(ff_head, _COMMIT, "the fast-forward head")
    assert ff_head == side_one, (
        f"a fast-forward merge should move main to the side tip {side_one!r}, it reports "
        f"{ff_head!r}"
    )
    side_two = cc.put_file(repositoryName=repo, branchName="side", filePath="two.txt",
                           fileContent=b"two\n", parentCommitId=side_one,
                           commitMessage="two")["commitId"]
    _shaped(side_two, _COMMIT, "the second side commit id")
    assert side_two not in (root, side_one), (
        f"the second side commit should be new, it reports {side_two!r}"
    )
    squash_head = cc.merge_branches_by_squash(
        repositoryName=repo, sourceCommitSpecifier="side", destinationCommitSpecifier="main",
        targetBranch="main", commitMessage="squash side")["commitId"]
    _shaped(squash_head, _COMMIT, "the squash merge commit id")
    assert squash_head not in (root, side_one, side_two), (
        f"a squash merge should write a new commit on main, it reports {squash_head!r}"
    )
    main_head = cc.get_branch(repositoryName=repo, branchName="main")["branch"]["commitId"]
    assert main_head == squash_head, (
        f"main should be at the squash commit {squash_head!r}, GetBranch reports {main_head!r}"
    )

    expected = {(trigger["name"], "refs/heads/main", ff_head),
                (trigger["name"], "refs/heads/main", squash_head)}
    seen: set = set()
    start = time.monotonic()
    while not expected <= seen:
        seen.update(_changes(sqs, queue_url))
        assert time.monotonic() - start < _WAIT_S, (
            f"after {_WAIT_S}s the trigger delivered {seen!r}, expected {expected!r}"
        )
    latency = time.monotonic() - start
    # A record for the side branch would be published beside these; read on for 3x the latency.
    end = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < end:
        seen.update(_changes(sqs, queue_url))
    assert seen == expected, (
        f"the main-scoped trigger should publish only main's two merge heads {expected!r}, "
        f"got {seen!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
