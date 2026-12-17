"""create-pipe-sns-topic-target-batch-size-above-10-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-pipe-sns-topic-target-batch-size-above-10-rejected"
GROUP = "validation"
SERVICES = ["pipes"]

_LABEL = {"sim2real": CHECK}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An SNS topic target caps a pipe's batch at 10: CreatePipe with an SQS-source BatchSize of 11
    is a ValidationException that creates nothing, while BatchSize 10 is accepted and read back.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-pipes-batching-concurrency.html
    """
    pipes = ctx.client("pipes")
    source = _make_queue(ctx)
    topic = _make_topic(ctx)
    role = _make_role(ctx, source, topic)
    common = {"RoleArn": role, "Source": source, "Target": topic, "DesiredState": "STOPPED", "Tags": dict(_LABEL)}

    ten = ctx.unique_name("sim2real-scap-10-")
    _accepted_create(ctx, Name=ten, SourceParameters=_sqs_batch(10), **common)
    stored = _until_stable(ctx, ten)
    assert (stored["CurrentState"], stored["Target"]) == ("STOPPED", topic), (
        f"the BatchSize 10 pipe settled as {stored['CurrentState']!r} with a target matching: "
        f"{stored['Target'] == topic}"
    )
    assert stored["SourceParameters"]["SqsQueueParameters"] == _sqs_batch(10)["SqsQueueParameters"], (
        f"the BatchSize 10 pipe reads back {stored['SourceParameters']!r}"
    )

    eleven = ctx.unique_name("sim2real-scap-11-")
    ctx.on_cleanup(lambda n=eleven: _remove_pipe(ctx, n))
    answer = _refused(lambda: pipes.create_pipe(Name=eleven, SourceParameters=_sqs_batch(11), **common))
    field = {"Name": "BatchSize",
             "Message": "The configured batch size 11 is greater than the max supported batch size 10 for target sns."}
    assert answer == ("ValidationException", json.dumps({"ValidationErrorFields": [field]}, separators=(",", ":"))), (
        f"BatchSize 11 into an SNS target was answered {answer!r}"
    )
    listed = _listed_with(ctx, "sim2real-scap-", ten)
    assert eleven not in listed, "ListPipes shows the refused BatchSize 11 pipe beside the accepted one"


def _sqs_batch(size: int) -> dict:
    return {"SqsQueueParameters": {"BatchSize": size, "MaximumBatchingWindowInSeconds": 2}}


def _refused(call) -> tuple[str, str]:
    """The (code, message) a refused call raises; a call that succeeds fails the check."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, got a success: {out!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _listed_with(ctx, prefix: str, wanted: str) -> set[str]:
    """Every pipe name ListPipes returns under ``prefix``, polled until ``wanted`` is among them."""
    paginator = ctx.client("pipes").get_paginator("list_pipes")
    deadline = time.monotonic() + 60.0
    while True:
        names: set[str] = set()
        for page in paginator.paginate(NamePrefix=prefix):
            names.update(p["Name"] for p in page["Pipes"])
        if wanted in names:
            return names
        if time.monotonic() > deadline:
            raise AssertionError(f"ListPipes never listed the accepted pipe; it listed {len(names)} pipe(s)")
        time.sleep(2)


def _make_queue(ctx) -> str:
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-scap-q-")
    url = sqs.create_queue(QueueName=name, tags=dict(_LABEL))["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert re.fullmatch(rf"arn:aws[a-z-]*:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(name)}", arn), (
        f"GetQueueAttributes returned QueueArn {arn!r}, not the new queue's ARN"
    )
    return arn


def _make_topic(ctx) -> str:
    sns = ctx.client("sns")
    name = ctx.unique_name("sim2real-scap-t-")
    arn = sns.create_topic(Name=name, Tags=[{"Key": k, "Value": v} for k, v in _LABEL.items()])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=arn), "NotFound"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:sns:{re.escape(ctx.region)}:{ctx.account}:{re.escape(name)}", arn), (
        f"CreateTopic returned TopicArn {arn!r}, not the new topic's ARN"
    )
    return arn


def _make_role(ctx, queue_arn: str, topic_arn: str) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-scap-r-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "pipes.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": k, "Value": v} for k, v in _LABEL.items()])["Role"]["Arn"]
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"CreateRole returned Role.Arn {arn!r}, not the new role's ARN"
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grants = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"],
         "Resource": queue_arn},
        {"Effect": "Allow", "Action": "sns:Publish", "Resource": topic_arn},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="queue-to-topic", PolicyDocument=json.dumps(grants))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="queue-to-topic"),
                             "NoSuchEntity"))
    return arn


def _accepted_create(ctx, **request) -> None:
    """CreatePipe expected to succeed, retried a bounded number of times while the new role propagates."""
    pipes = ctx.client("pipes")
    name = request["Name"]
    ctx.on_cleanup(lambda: _remove_pipe(ctx, name))
    delay = 2.0
    for attempt in range(10):
        try:
            pipes.create_pipe(**request)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 8.0)


def _until_stable(ctx, name: str) -> dict:
    """DescribePipe after the pipe leaves its CREATING/UPDATING/STARTING/STOPPING state."""
    pipes = ctx.client("pipes")
    left = ctx.time_left()
    deadline = time.monotonic() + (120.0 if left is None else max(10.0, min(120.0, left - 60.0)))
    while True:
        desc = pipes.describe_pipe(Name=name)
        if not desc["CurrentState"].endswith("ING"):
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"pipe still {desc['CurrentState']!r} when the wait ran out")
        time.sleep(2)


def _remove_pipe(ctx, name: str) -> None:
    """DeletePipe when no transition is running, then poll DescribePipe until NotFound."""
    pipes = ctx.client("pipes")
    deadline = time.monotonic() + 150.0
    issued = False
    while time.monotonic() < deadline:
        try:
            state = pipes.describe_pipe(Name=name)["CurrentState"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        if not issued and not state.endswith("ING"):
            try:
                pipes.delete_pipe(Name=name)
                issued = True
            except ClientError as exc:
                if exc.response["Error"]["Code"] not in ("NotFoundException", "ConflictException"):
                    raise
        time.sleep(2)
    raise AssertionError(f"pipe {name} still existed 150 s after its teardown began")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
