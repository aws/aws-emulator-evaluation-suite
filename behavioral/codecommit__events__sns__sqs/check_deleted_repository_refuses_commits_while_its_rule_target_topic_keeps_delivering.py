"""deleted-repository-refuses-commits-while-its-rule-target-topic-keeps-delivering."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-repository-refuses-commits-while-its-rule-target-topic-keeps-delivering"
GROUP = "repository-events"
SERVICES = ["codecommit", "events", "sns", "sqs"]

_DETAIL_TYPE = "CodeCommit Repository State Change"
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


def _receive(sqs, url: str) -> list[dict]:
    """One long-poll batch, each message deleted and its SNS envelope parsed."""
    out = []
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
    for m in got.get("Messages", []):
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
        out.append(json.loads(m["Body"]))
    return out


def _state_change(env: dict) -> dict | None:
    """The EventBridge event an envelope carries when it is a repository state change."""
    try:
        event = json.loads(env["Message"])
    except ValueError:
        return None
    if isinstance(event, dict) and event.get("detail-type") == _DETAIL_TYPE:
        return event
    return None


def _first(sqs, url: str, wanted, budget_s: float, rest: list[dict]):
    """Receive until an envelope satisfies ``wanted``: (seconds, envelope), or None on timeout.

    Every other envelope received meanwhile is appended to ``rest``.
    """
    start = time.monotonic()
    while time.monotonic() - start < budget_s:
        for env in _receive(sqs, url):
            if wanted(env):
                return time.monotonic() - start, env
            rest.append(env)
    return None


def _commit_of(env: dict):
    return (_state_change(env) or {}).get("detail", {}).get("commitId")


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
    """Deleting a repository leaves the SNS topic its EventBridge rule targets in place: the rule
    still lists the topic, the deleted repository refuses a commit that emits no state change,
    and a publish to the surviving topic still reaches the queue.

    Reference: https://docs.aws.amazon.com/codecommit/latest/userguide/getting-started-cc.html
    """
    cc = ctx.client("codecommit")
    events = ctx.client("events")
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    base = ctx.unique_name("sim2real-xsvc-ccevt-")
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
    meta = cc.create_repository(repositoryName=repo, tags={"sim2real": CHECK})["repositoryMetadata"]
    ctx.on_cleanup(lambda: cc.delete_repository(repositoryName=repo))
    repo_arn, repo_id = meta["Arn"], meta["repositoryId"]
    assert _UUID.fullmatch(repo_id), f"CreateRepository returned a repositoryId shaped {repo_id!r}"

    rule = base
    rule_arn = events.put_rule(
        Name=rule,
        EventPattern=json.dumps(
            {"source": ["aws.codecommit"], "detail-type": [_DETAIL_TYPE], "resources": [repo_arn]}
        ),
        State="ENABLED",
        Tags=tag,
    )["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule), "ResourceNotFoundException"))
    policy = json.loads(sns.get_topic_attributes(TopicArn=topic_arn)["Attributes"]["Policy"])
    policy["Statement"].append(
        {
            "Sid": "RuleMayPublish",
            "Effect": "Allow",
            "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sns:Publish",
            "Resource": topic_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
        }
    )
    sns.set_topic_attributes(
        TopicArn=topic_arn, AttributeName="Policy", AttributeValue=json.dumps(policy)
    )
    put = events.put_targets(Rule=rule, Targets=[{"Id": "topic", "Arn": topic_arn}])
    assert put["FailedEntryCount"] == 0, f"PutTargets refused the topic: {put['FailedEntries']!r}"
    ctx.on_cleanup(
        _teardown(
            lambda: events.remove_targets(Rule=rule, Ids=["topic"]), "ResourceNotFoundException"
        )
    )

    # The wiring works: a commit's state change reaches the queue through the topic. A new rule
    # can take a short while to start matching, so commits repeat until one's event arrives.
    accepted: list[str] = []
    early: list[dict] = []
    found = None
    for attempt in range(5):
        commit = cc.put_file(
            repositoryName=repo, branchName="main", filePath="notes.txt",
            fileContent=f"revision {attempt}\n".encode(), commitMessage=f"revision {attempt}",
            **({"parentCommitId": accepted[-1]} if accepted else {}),
        )["commitId"]
        accepted.append(commit)
        found = _first(sqs, queue_url, lambda e, c=commit: _commit_of(e) == c, 45.0, early)
        if found:
            break
    assert found, f"no state change for {len(accepted)} commit(s) reached the queue: {early!r}"
    latency, env = found
    event = _state_change(env)
    assert env["TopicArn"] == topic_arn and event["resources"] == [repo_arn], (
        f"the state change came through {env['TopicArn']!r} for resources {event['resources']!r}"
    )
    assert event["detail"].get("repositoryName") == repo, (
        f"the state change names repository {event['detail'].get('repositoryName')!r}"
    )

    deleted = cc.delete_repository(repositoryName=repo)
    assert deleted.get("repositoryId") == repo_id, (
        f"DeleteRepository returned repositoryId {deleted.get('repositoryId')!r}, "
        "not the one CreateRepository returned"
    )
    refused = _refusal(
        lambda: cc.put_file(
            repositoryName=repo, branchName="main", filePath="notes.txt",
            fileContent=b"two\n", parentCommitId=commit, commitMessage="after delete",
        )
    )
    assert refused[0] == "RepositoryDoesNotExistException" and repo in refused[1], (
        f"a commit to the deleted repository answered {refused!r}"
    )

    # The rule, its target and the topic all outlive the repository.
    described = events.describe_rule(Name=rule)
    assert described["State"] == "ENABLED", f"the rule is now {described['State']!r}"
    targets = [t["Arn"] for t in events.list_targets_by_rule(Rule=rule)["Targets"]]
    assert targets == [topic_arn], f"the rule's targets are now {targets!r}"
    attrs = sns.get_topic_attributes(TopicArn=topic_arn)["Attributes"]
    assert attrs["TopicArn"] == topic_arn, f"the rule's topic reads back as {attrs['TopicArn']!r}"

    marker = ctx.unique_name("after-delete-")
    sns.publish(TopicArn=topic_arn, Message=marker)
    seen: list[dict] = []
    got = _first(sqs, queue_url, lambda e: e.get("Message") == marker, 120.0, seen)
    assert got, f"the direct publish never reached the queue; saw {seen!r}"
    direct = got[1]
    assert direct["TopicArn"] == topic_arn, (
        f"the direct publish came through {direct['TopicArn']!r}, not the rule's topic"
    )

    # After the delete nothing but the direct publish, at most one repository-level state
    # change for this repository (no event, no commitId) and at most one late state change per
    # accepted commit whose event had not yet arrived reaches the queue: no reference event for
    # the refused commit and no repeat of an event already delivered.
    delivered = {c for c in map(_commit_of, early + [env]) if c}
    pending = set(accepted) - delivered
    deadline = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < deadline:
        seen.extend(_receive(sqs, queue_url))
    repo_level = {"callerUserArn", "repositoryId", "repositoryName"}
    level, stray = [], []
    for e in seen:
        if e.get("Message") == marker:
            continue
        change = _state_change(e)
        detail = (change or {}).get("detail", {})
        if change and detail.get("commitId") in pending and detail.get("repositoryName") == repo:
            pending.discard(detail["commitId"])
        elif (
            change
            and set(detail) == repo_level
            and (detail["repositoryId"], detail["repositoryName"]) == (repo_id, repo)
        ):
            level.append(e)
        else:
            stray.append(e)
    assert stray == [] and len(level) <= 1, (
        f"after the delete {len(stray)} other message(s) and {len(level)} repository-level "
        f"state change(s) reached the queue: {stray + level!r}"
    )
    final = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=5)
    assert final.get("Messages", []) == [], (
        f"a final receive after the quiet window returned {len(final['Messages'])} message(s)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
