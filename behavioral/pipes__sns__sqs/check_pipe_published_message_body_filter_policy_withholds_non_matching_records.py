"""pipe-published-message-body-filter-policy-withholds-non-matching-records."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pipe-published-message-body-filter-policy-withholds-non-matching-records"
GROUP = "pipe-targets"
SERVICES = ["pipes", "sns", "sqs"]

_TAG = {"Key": "sim2real", "Value": "pipes-sns-filter"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _queue(ctx, sqs, label: str) -> tuple[str, str]:
    """A tagged queue; returns (url, arn)."""
    url = sqs.create_queue(
        QueueName=ctx.unique_name(f"sim2real-xsvc-pipesns-{label}-"),
        tags={_TAG["Key"]: _TAG["Value"]},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]
    return url, arn


def _subscribe(ctx, sqs, sns, topic_arn: str, label: str, attributes: dict) -> str:
    """A queue the topic may send to, subscribed with ``attributes``; returns its url."""
    url, arn = _queue(ctx, sqs, label)
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "sns.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}},
        }],
    }
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})
    sub = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=arn,
                        Attributes=attributes, ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=sub), "NotFound"))
    return url


def _pipe_role(ctx, iam, source_arn: str, topic_arn: str) -> str:
    """A role Pipes assumes: consume the source queue and publish to the one topic."""
    name = ctx.unique_name("sim2real-xsvc-pipesns-r-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "pipes.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=[_TAG]
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    allow = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow",
             "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"],
             "Resource": source_arn},
            {"Effect": "Allow", "Action": "sns:Publish", "Resource": topic_arn},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="pipe", PolicyDocument=json.dumps(allow))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="pipe"), "NoSuchEntity"))
    return arn


def _wait_pipe_gone(pipes, name: str, budget_s: float = 120.0) -> None:
    """Poll until the pipe reads as not found, so nothing it uses is removed under it."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            pipes.describe_pipe(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"pipe {name!r} still exists {budget_s}s after its delete")
        time.sleep(2)


def _delete_pipe(pipes, name: str) -> None:
    pipes.delete_pipe(Name=name)
    _wait_pipe_gone(pipes, name)


def _running_pipe(ctx, pipes, *, role_arn: str, source_arn: str, topic_arn: str,
                  template: str) -> str:
    """Create the pipe, retrying while IAM propagates, and wait for it to run; returns its name."""
    name = ctx.unique_name("sim2real-xsvc-pipesns-")[:64]
    for attempt in range(10):
        try:
            pipes.create_pipe(
                Name=name, RoleArn=role_arn, DesiredState="RUNNING",
                Source=source_arn,
                SourceParameters={"SqsQueueParameters": {"BatchSize": 1}},
                Target=topic_arn,
                TargetParameters={"InputTemplate": template},
                Tags={_TAG["Key"]: _TAG["Value"]},
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 16))
    ctx.on_cleanup(_teardown(lambda: _delete_pipe(pipes, name), "NotFoundException"))
    deadline = time.monotonic() + 180
    while True:
        described = pipes.describe_pipe(Name=name)
        state = described["CurrentState"]
        if state == "RUNNING":
            return name
        assert not state.endswith("FAILED"), (
            f"pipe reached {state!r}: {described.get('StateReason')!r}"
        )
        assert time.monotonic() < deadline, f"pipe still {state!r} after 180s"
        time.sleep(2)


def _drain(sqs, url: str) -> list[dict]:
    """One short receive; every message read is deleted so it is counted once."""
    msgs = sqs.receive_message(
        QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2
    ).get("Messages", [])
    for m in msgs:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return msgs


@tags("axis:negative-delivery", "cap:c7", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A MessageBody-scoped filter policy is evaluated on the JSON a pipe publishes: the filtered
    subscriber never receives the record whose rendered tier fails it, while an unfiltered one does.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/sns-message-filtering-scope.html
    """
    pipes = ctx.client("pipes")
    iam = ctx.client("iam")
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    topic_arn = sns.create_topic(
        Name=ctx.unique_name("sim2real-xsvc-pipefilter-t-"), Tags=[_TAG]
    )["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))
    everything = _subscribe(ctx, sqs, sns, topic_arn, "all", {"RawMessageDelivery": "true"})
    gold_only = _subscribe(ctx, sqs, sns, topic_arn, "gold", {
        "RawMessageDelivery": "true",
        "FilterPolicyScope": "MessageBody",
        "FilterPolicy": json.dumps({"tier": ["gold"]}),
    })
    source_url, source_arn = _queue(ctx, sqs, "src")
    role_arn = _pipe_role(ctx, iam, source_arn, topic_arn)
    name = _running_pipe(
        ctx, pipes, role_arn=role_arn, source_arn=source_arn, topic_arn=topic_arn,
        template='{"tier": <$.body.level>, "id": <$.body.id>}',
    )

    def ids(url: str, into: set[tuple[str, str]]) -> None:
        for m in _drain(sqs, url):
            body = json.loads(m["Body"])
            into.add((body.get("id"), body.get("tier")))

    started = time.monotonic()
    sqs.send_message(QueueUrl=source_url, MessageBody=json.dumps({"id": "s1", "level": "silver"}))
    sqs.send_message(QueueUrl=source_url, MessageBody=json.dumps({"id": "g1", "level": "gold"}))

    control: set[tuple[str, str]] = set()
    filtered: set[tuple[str, str]] = set()
    want = {("s1", "silver"), ("g1", "gold")}
    deadline = started + 120
    while not (want <= control and ("g1", "gold") in filtered) and time.monotonic() < deadline:
        ids(everything, control)
        ids(gold_only, filtered)
    assert want <= control, (
        f"the unfiltered subscriber holds {sorted(control)!r}; it must receive both records"
    )
    assert ("g1", "gold") in filtered, (
        f"the filtered subscriber holds {sorted(filtered)!r}; the gold record matches its policy"
    )

    # The unfiltered subscriber's copy of s1 is the barrier; hold a window sized from its latency.
    latency = time.monotonic() - started
    deadline = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < deadline:
        ids(gold_only, filtered)
    assert filtered == {("g1", "gold")}, (
        f"the tier=gold MessageBody filter let through {sorted(filtered)!r}; only g1 matches"
    )

    _delete_pipe(pipes, name)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
