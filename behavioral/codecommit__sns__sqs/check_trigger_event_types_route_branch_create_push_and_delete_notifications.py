"""trigger-event-types-route-branch-create-push-and-delete-notifications."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "trigger-event-types-route-branch-create-push-and-delete-notifications"
GROUP = "eventing"
SERVICES = ["codecommit", "sns", "sqs"]

_LABEL = "trigger-event-routing"
_ARRIVAL_BUDGET_S = 150.0
_BRANCH = "topic-work"
_COMMIT = r"[0-9a-f]{40}"
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_CONFIG_ID = r"\S+"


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


def _pull(sqs, queue_url: str) -> list:
    """CodeCommit records from every raw SNS message received now; each message is deleted."""
    got = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10,
                              WaitTimeSeconds=2).get("Messages") or []
    records = []
    for message in got:
        sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=message["ReceiptHandle"])
        records.extend(json.loads(message["Body"])["Records"])
    return records


def _signature(record: dict) -> tuple:
    """(trigger name, ref, commit, created, deleted) for each reference a record carries."""
    return tuple(
        (record["eventTriggerName"], ref.get("ref"), ref.get("commit"),
         bool(ref.get("created")), bool(ref.get("deleted")))
        for ref in record["codecommit"]["references"]
    )


@tags("axis:happy-path", "cap:c1", "concern:eventing", "concern:data-plane", "plane:data",
      "dp:api")
def run(ctx) -> None:
    """Each trigger fires only on its event type: createReference on a new branch, updateReference
    on a commit, deleteReference on a branch delete, while "all" fires on every one, and each
    record carries the repository ARN, the trigger's configuration id and its customData.

    Reference: https://docs.aws.amazon.com/codecommit/latest/userguide/how-to-notify-sns.html
    Reference: https://docs.aws.amazon.com/codecommit/latest/APIReference/API_RepositoryTrigger.html
    """
    cc = ctx.client("codecommit")
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    topic_name = ctx.unique_name("sim2real-xsvc-evr-")
    topic_arn = sns.create_topic(Name=topic_name,
                                 Tags=[{"Key": "sim2real", "Value": _LABEL}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))
    _shaped(topic_arn, rf"{_arn(ctx, 'sns')}:{re.escape(topic_name)}", "the topic ARN")

    queue_name = ctx.unique_name("sim2real-xsvc-evrq-")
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

    repo = ctx.unique_name("sim2real-xsvc-evrr-")
    repo_arn = cc.create_repository(repositoryName=repo,
                                    tags={"sim2real": _LABEL})["repositoryMetadata"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: cc.delete_repository(repositoryName=repo),
                             "RepositoryDoesNotExistException"))
    _shaped(repo_arn, rf"{_arn(ctx, 'codecommit')}:{re.escape(repo)}", "the repository ARN")
    base = cc.put_file(repositoryName=repo, branchName="main", filePath="base.txt",
                       fileContent=b"base\n", commitMessage="base")["commitId"]
    _shaped(base, _COMMIT, "the first commit id")

    triggers = {
        kind: {"name": ctx.unique_name(f"sim2real-xsvc-{kind}-"), "destinationArn": topic_arn,
               "customData": f"fires-on={kind}", "branches": [], "events": [event]}
        for kind, event in (("create", "createReference"), ("update", "updateReference"),
                            ("delete", "deleteReference"), ("every", "all"))
    }
    config_id = cc.put_repository_triggers(repositoryName=repo,
                                           triggers=list(triggers.values()))["configurationId"]
    _shaped(config_id, _CONFIG_ID, "the trigger configuration id")
    ctx.on_cleanup(_teardown(lambda: cc.put_repository_triggers(repositoryName=repo,
                                                                triggers=[]),
                             "RepositoryDoesNotExistException"))
    stored = cc.get_repository_triggers(repositoryName=repo)
    assert stored["configurationId"] == config_id, (
        f"GetRepositoryTriggers reports configurationId {stored['configurationId']!r}, expected "
        f"the one PutRepositoryTriggers returned, {config_id!r}"
    )
    stored_events = sorted((t["name"], tuple(t["events"])) for t in stored["triggers"])
    wanted_events = sorted((t["name"], tuple(t["events"])) for t in triggers.values())
    assert stored_events == wanted_events, (
        f"the stored triggers' events are {stored_events!r}, expected {wanted_events!r}"
    )

    # Three ref changes on one branch: create it, commit to it, delete it.
    cc.create_branch(repositoryName=repo, branchName=_BRANCH, commitId=base)
    pushed = cc.put_file(repositoryName=repo, branchName=_BRANCH, filePath="work.txt",
                         fileContent=b"work\n", parentCommitId=base,
                         commitMessage="work on the branch")["commitId"]
    _shaped(pushed, _COMMIT, "the branch commit id")
    assert pushed != base, f"the branch commit should be new, it reuses {base!r}"
    deleted = cc.delete_branch(repositoryName=repo, branchName=_BRANCH)["deletedBranch"]
    assert deleted["commitId"] == pushed, (
        f"DeleteBranch reports the branch at {deleted['commitId']!r}, expected its head "
        f"{pushed!r}"
    )

    ref = f"refs/heads/{_BRANCH}"
    create_change = (ref, base, True, False)
    update_change = (ref, pushed, False, False)
    delete_change = (ref, pushed, False, True)
    expected = {
        triggers["create"]["name"]: {create_change},
        triggers["update"]["name"]: {update_change},
        triggers["delete"]["name"]: {delete_change},
        triggers["every"]["name"]: {create_change, update_change, delete_change},
    }

    seen: dict = {}
    records: list = []
    start = time.monotonic()
    while True:
        for record in _pull(sqs, queue_url):
            records.append(record)
            for name, *change in _signature(record):
                seen.setdefault(name, set()).add(tuple(change))
        if all(expected[name] <= seen.get(name, set()) for name in expected):
            latency = time.monotonic() - start
            break
        assert time.monotonic() - start < _ARRIVAL_BUDGET_S, (
            f"after {_ARRIVAL_BUDGET_S}s the triggers delivered {seen!r}, expected at least "
            f"{expected!r}"
        )
    # A trigger firing on an event outside its list would publish at the same moment as the
    # expected ones; keep reading for three times the observed delivery time to catch it.
    window_end = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < window_end:
        for record in _pull(sqs, queue_url):
            records.append(record)
            for name, *change in _signature(record):
                seen.setdefault(name, set()).add(tuple(change))

    assert seen == expected, (
        f"each trigger should fire on exactly its own event types; delivered {seen!r}, "
        f"expected {expected!r}"
    )

    by_name = {t["name"]: t for t in triggers.values()}
    for record in records:
        trigger = by_name[record["eventTriggerName"]]
        assert (record["eventSource"], record["eventSourceARN"], record["eventName"]) == (
            "aws:codecommit", repo_arn, "ReferenceChanges"), (
            f"expected a ReferenceChanges record from aws:codecommit for this repository, got "
            f"{record['eventSource']!r} {record['eventSourceARN']!r} {record['eventName']!r}"
        )
        assert record["eventTriggerConfigId"] == config_id, (
            f"the record for {trigger['name']!r} carries eventTriggerConfigId "
            f"{record['eventTriggerConfigId']!r}, expected {config_id!r}"
        )
        assert record.get("customData") == trigger["customData"], (
            f"the record for {trigger['name']!r} carries customData "
            f"{record.get('customData')!r}, expected {trigger['customData']!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
