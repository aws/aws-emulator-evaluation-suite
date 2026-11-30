"""deleted-repository-refuses-commits-while-its-trigger-topic-keeps-delivering."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-repository-refuses-commits-while-its-trigger-topic-keeps-delivering"
GROUP = "repository-triggers"
SERVICES = ["codecommit", "sns", "sqs"]

_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; an acceptance raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _drain(sqs, url: str) -> list[dict]:
    """One long-poll batch, each message deleted and its SNS envelope parsed."""
    out = []
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
    for m in got.get("Messages", []):
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
        out.append(json.loads(m["Body"]))
    return out


def _await(sqs, url: str, wanted, budget_s: float = 120.0) -> tuple[float, dict, list[dict]]:
    """Drain until an envelope satisfies ``wanted``: (seconds taken, that envelope, the rest)."""
    start = time.monotonic()
    others: list[dict] = []
    while time.monotonic() - start < budget_s:
        for env in _drain(sqs, url):
            if wanted(env):
                return time.monotonic() - start, env, others
            others.append(env)
    raise AssertionError(f"no matching message reached the queue in {budget_s} s; saw {others!r}")


def _trigger_commits(env: dict) -> list[str]:
    """Commit ids a CodeCommit trigger notification carries, or [] for any other message."""
    try:
        body = json.loads(env["Message"])
    except ValueError:
        return []
    return [
        ref.get("commit")
        for rec in body.get("Records", [])
        for ref in rec.get("codecommit", {}).get("references", [])
    ]


@tags(
    "axis:negative-delivery",
    "cap:c1",
    "concern:eventing",
    "concern:negative-classes",
    "dp:api",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """Deleting a repository leaves its trigger's SNS topic and subscription in place: the deleted
    repository refuses a commit and nothing reaches the topic's queue, while a publish to the
    surviving topic still arrives there.

    Reference: https://docs.aws.amazon.com/codecommit/latest/userguide/getting-started-cc.html
    """
    cc = ctx.client("codecommit")
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    base = ctx.unique_name("sim2real-xsvc-cctrg-")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    queue_url = sqs.create_queue(QueueName=base, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(
        _teardown(
            lambda: sqs.delete_queue(QueueUrl=queue_url), "AWS.SimpleQueueService.NonExistentQueue"
        )
    )
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["QueueArn"])[
        "Attributes"
    ]["QueueArn"]
    topic_arn = sns.create_topic(Name=base, Tags=tag)["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))
    sqs.set_queue_attributes(
        QueueUrl=queue_url,
        Attributes={
            "Policy": json.dumps(
                {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": {"Service": "sns.amazonaws.com"},
                            "Action": "sqs:SendMessage",
                            "Resource": queue_arn,
                            "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}},
                        }
                    ],
                }
            )
        },
    )
    sub_arn = sns.subscribe(
        TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn, ReturnSubscriptionArn=True
    )["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=sub_arn), "NotFound"))

    repo = base
    repo_id = cc.create_repository(repositoryName=repo, tags={"sim2real": CHECK})[
        "repositoryMetadata"
    ]["repositoryId"]
    ctx.on_cleanup(lambda: cc.delete_repository(repositoryName=repo))
    assert _UUID.fullmatch(repo_id), f"CreateRepository returned a repositoryId shaped {repo_id!r}"
    first = cc.put_file(
        repositoryName=repo, branchName="main", filePath="README.md",
        fileContent=b"first\n", commitMessage="first commit",
    )["commitId"]
    cc.put_repository_triggers(
        repositoryName=repo,
        triggers=[
            {
                "name": "to-topic",
                "destinationArn": topic_arn,
                "branches": [],
                "events": ["all"],
            }
        ],
    )

    # The wiring works: a real commit reaches the queue through the trigger.
    second = cc.put_file(
        repositoryName=repo, branchName="main", filePath="README.md",
        fileContent=b"second\n", parentCommitId=first, commitMessage="second commit",
    )["commitId"]
    latency, env, others = _await(sqs, queue_url, lambda e: second in _trigger_commits(e))
    assert env["TopicArn"] == topic_arn, (
        f"the trigger notification came through {env['TopicArn']!r}, not the trigger's topic"
    )
    before_delete = [_trigger_commits(e) for e in [*others, env] if _trigger_commits(e)]
    assert before_delete == [[second]], (
        f"before the delete the trigger delivered notifications for {before_delete!r}, "
        "expected exactly one naming the second commit"
    )

    deleted = cc.delete_repository(repositoryName=repo)
    assert deleted.get("repositoryId") == repo_id, (
        f"DeleteRepository returned repositoryId {deleted.get('repositoryId')!r}, "
        "not the one CreateRepository returned"
    )
    listed = [
        r["repositoryName"]
        for page in cc.get_paginator("list_repositories").paginate()
        for r in page["repositories"]
    ]
    assert repo not in listed, "the deleted repository is still listed by ListRepositories"
    refused = _refusal(
        lambda: cc.put_file(
            repositoryName=repo, branchName="main", filePath="README.md",
            fileContent=b"third\n", parentCommitId=second, commitMessage="after delete",
        )
    )
    assert refused[0] == "RepositoryDoesNotExistException" and repo in refused[1], (
        f"a commit to the deleted repository answered {refused!r}"
    )

    # The topic and its subscription outlive the repository.
    attrs = sns.get_topic_attributes(TopicArn=topic_arn)["Attributes"]
    assert attrs["TopicArn"] == topic_arn, f"the trigger topic reads back as {attrs['TopicArn']!r}"
    subs = [
        s["SubscriptionArn"]
        for page in sns.get_paginator("list_subscriptions_by_topic").paginate(TopicArn=topic_arn)
        for s in page["Subscriptions"]
    ]
    assert subs == [sub_arn], f"the trigger topic's subscriptions are now {subs!r}"

    # A publish to the surviving topic arrives; nothing else reaches the queue after the delete,
    # no trigger notification at all, a repeat of the accepted commit's included.
    marker = ctx.unique_name("after-delete-")
    sns.publish(TopicArn=topic_arn, Message=marker)
    _, direct, late = _await(sqs, queue_url, lambda e: e.get("Message") == marker)
    assert direct["TopicArn"] == topic_arn, (
        f"the direct publish came through {direct['TopicArn']!r}, not the trigger's topic"
    )
    deadline = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < deadline:
        late.extend(_drain(sqs, url=queue_url))
    stray = [e for e in late if e.get("Message") != marker]
    assert stray == [], (
        f"{len(stray)} message(s) other than the direct publish reached the queue after the "
        f"repository was deleted: {stray!r}"
    )
    final = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=5)
    assert final.get("Messages", []) == [], (
        f"a final receive after the quiet window returned {len(final['Messages'])} message(s)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
