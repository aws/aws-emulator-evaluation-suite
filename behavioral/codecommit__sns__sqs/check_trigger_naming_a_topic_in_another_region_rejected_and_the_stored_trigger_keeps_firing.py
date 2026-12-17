"""trigger-naming-a-topic-in-another-region-rejected-and-the-stored-trigger-keeps-firing."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "trigger-naming-a-topic-in-another-region-rejected-and-the-stored-trigger-keeps-firing"
GROUP = "eventing"
SERVICES = ["codecommit", "sns", "sqs"]

_LABEL = "trigger-region"
_WAIT_S = 120.0
_COMMIT = r"[0-9a-f]{40}"
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_REGION_MESSAGE = "Repository trigger destination arn must be for the same region as your repository"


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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises, quoting the response."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {answer!r}")


def _await_commit(sqs, queue_url: str, commit: str) -> list:
    """Every CodeCommit record read until one names ``commit``; raises after ``_WAIT_S``."""
    deadline = time.monotonic() + _WAIT_S
    records: list = []
    while True:
        got = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10,
                                  WaitTimeSeconds=5).get("Messages") or []
        for message in got:
            sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=message["ReceiptHandle"])
            records.extend(json.loads(message["Body"])["Records"])
        if any(ref.get("commit") == commit
               for r in records for ref in r["codecommit"]["references"]):
            return records
        assert time.monotonic() < deadline, (
            f"no record naming commit {commit!r} arrived within {_WAIT_S}s; read {records!r}"
        )


@tags("axis:rejection", "cap:c1", "concern:eventing", "concern:negative-classes",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """PutRepositoryTriggers refuses a trigger whose SNS topic ARN names another Region with
    InvalidRepositoryTriggerRegionException and keeps the stored set, whose same-Region trigger
    still publishes the next commit to its topic.

    Reference: https://docs.aws.amazon.com/codecommit/latest/APIReference/API_PutRepositoryTriggers.html
    """
    cc = ctx.client("codecommit")
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    topic_name = ctx.unique_name("sim2real-xsvc-rgt-")
    topic_arn = sns.create_topic(Name=topic_name,
                                 Tags=[{"Key": "sim2real", "Value": _LABEL}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))
    _shaped(topic_arn, rf"{_arn(ctx, 'sns')}:{re.escape(topic_name)}", "the topic ARN")
    queue_name = ctx.unique_name("sim2real-xsvc-rgq-")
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

    repo = ctx.unique_name("sim2real-xsvc-rgr-")
    cc.create_repository(repositoryName=repo, tags={"sim2real": _LABEL})
    ctx.on_cleanup(_teardown(lambda: cc.delete_repository(repositoryName=repo),
                             "RepositoryDoesNotExistException"))
    first = cc.put_file(repositoryName=repo, branchName="main", filePath="a.txt",
                        fileContent=b"a\n", commitMessage="a")["commitId"]
    _shaped(first, _COMMIT, "the first commit id")

    home = {"name": ctx.unique_name("sim2real-xsvc-rgh-"), "destinationArn": topic_arn,
            "branches": ["main"], "events": ["updateReference"]}
    config_id = cc.put_repository_triggers(repositoryName=repo, triggers=[home])["configurationId"]
    ctx.on_cleanup(_teardown(lambda: cc.put_repository_triggers(repositoryName=repo,
                                                                triggers=[]),
                             "RepositoryDoesNotExistException"))
    _shaped(config_id, r"\S+", "the trigger configuration id")

    # The same topic ARN with only its Region changed; no topic is created there.
    parts = topic_arn.split(":")
    parts[3] = "us-east-1" if ctx.region != "us-east-1" else "us-west-2"
    away = {"name": ctx.unique_name("sim2real-xsvc-rga-"), "destinationArn": ":".join(parts),
            "branches": ["main"], "events": ["updateReference"]}
    code, message = _refusal(lambda: cc.put_repository_triggers(repositoryName=repo,
                                                                triggers=[home, away]))
    assert (code, message) == ("InvalidRepositoryTriggerRegionException", _REGION_MESSAGE), (
        f"expected InvalidRepositoryTriggerRegionException with {_REGION_MESSAGE!r}, got "
        f"{code!r} {message!r}"
    )

    stored = cc.get_repository_triggers(repositoryName=repo)
    assert stored["configurationId"] == config_id, (
        f"the refused call should keep configuration {config_id!r}, it is now "
        f"{stored['configurationId']!r}"
    )
    assert [(t["name"], t["destinationArn"]) for t in stored["triggers"]] == [
        (home["name"], topic_arn)], (
        f"the stored set should hold only the same-Region trigger, got {stored['triggers']!r}"
    )

    second = cc.put_file(repositoryName=repo, branchName="main", filePath="b.txt",
                         fileContent=b"b\n", parentCommitId=first,
                         commitMessage="b")["commitId"]
    _shaped(second, _COMMIT, "the second commit id")
    assert second != first, f"the second commit should be new, it reuses {first!r}"
    records = _await_commit(sqs, queue_url, second)
    fired = {(r["eventTriggerName"], r["eventTriggerConfigId"]) for r in records}
    assert fired == {(home["name"], config_id)}, (
        f"only the stored same-Region trigger should fire, under {config_id!r}; got {fired!r}"
    )
    refs = {(ref.get("ref"), ref.get("commit"))
            for r in records for ref in r["codecommit"]["references"]}
    assert refs == {("refs/heads/main", second)}, (
        f"the record should name main at the new commit {second!r}, got {refs!r}"
    )

    # The refused pair with the second ARN back in this Region is accepted.
    restored = dict(away, destinationArn=topic_arn)
    cc.put_repository_triggers(repositoryName=repo, triggers=[home, restored])
    names = sorted(t["name"] for t in cc.get_repository_triggers(repositoryName=repo)["triggers"])
    assert names == sorted([home["name"], restored["name"]]), (
        f"the same-Region pair should be stored, got trigger names {names!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
