"""update-pipe-batch-size-above-sns-target-cap-rejected-pipe-keeps-its-batch."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-pipe-batch-size-above-sns-target-cap-rejected-pipe-keeps-its-batch"
GROUP = "validation"
SERVICES = ["pipes"]

_OURS = {"sim2real": CHECK}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdatePipe enforces an SNS target's batch cap of 10 like CreatePipe: raising BatchSize to 11 is
    a ValidationException that leaves the stored batch unchanged, and lowering it to 4 is applied.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-pipes-batching-concurrency.html
    """
    pipes = ctx.client("pipes")
    queue = _queue(ctx)
    topic = _topic(ctx)
    role = _role(ctx, queue, topic)
    name = ctx.unique_name("sim2real-ucap-")
    _create(ctx, Name=name, RoleArn=role, Source=queue, Target=topic, DesiredState="STOPPED", Tags=dict(_OURS),
            SourceParameters={"SqsQueueParameters": _sqs(10)})
    first = _quiet(ctx, name)
    assert (first["CurrentState"], first["SourceParameters"]["SqsQueueParameters"]) == ("STOPPED", _sqs(10)), (
        f"the new pipe settled as {first['CurrentState']!r} with {first['SourceParameters']!r}"
    )

    raise_to = _refused(lambda: pipes.update_pipe(Name=name, RoleArn=role, SourceParameters={"SqsQueueParameters": _sqs(11)}))
    field = {"Name": "BatchSize",
             "Message": "The configured batch size 11 is greater than the max supported batch size 10 for target sns."}
    assert raise_to == ("ValidationException", json.dumps({"ValidationErrorFields": [field]}, separators=(",", ":"))), (
        f"UpdatePipe to BatchSize 11 was answered {raise_to!r}"
    )
    unchanged = _quiet(ctx, name)
    assert unchanged["SourceParameters"]["SqsQueueParameters"] == _sqs(10), (
        f"the refused UpdatePipe still changed the pipe to {unchanged['SourceParameters']!r}"
    )
    assert unchanged["LastModifiedTime"] == first["LastModifiedTime"], "the refused UpdatePipe moved LastModifiedTime"

    pipes.update_pipe(Name=name, RoleArn=role, SourceParameters={"SqsQueueParameters": _sqs(4)})
    lowered = _quiet(ctx, name)
    assert (lowered["CurrentState"], lowered["SourceParameters"]["SqsQueueParameters"]) == ("STOPPED", _sqs(4)), (
        f"after UpdatePipe to BatchSize 4 the pipe is {lowered['CurrentState']!r} with {lowered['SourceParameters']!r}"
    )


def _sqs(size: int) -> dict:
    return {"BatchSize": size, "MaximumBatchingWindowInSeconds": 3}


def _refused(call) -> tuple[str, str]:
    """Code and message of the refusal ``call`` raises; a success fails the check."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted where a refusal was expected: {reply!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _queue(ctx) -> str:
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-ucap-q-")
    url = sqs.create_queue(QueueName=name, tags=dict(_OURS))["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert re.fullmatch(rf"arn:aws[a-z-]*:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(name)}", arn), (
        f"GetQueueAttributes returned QueueArn {arn!r}, not the new queue's ARN"
    )
    return arn


def _topic(ctx) -> str:
    sns = ctx.client("sns")
    name = ctx.unique_name("sim2real-ucap-t-")
    arn = sns.create_topic(Name=name, Tags=[{"Key": k, "Value": v} for k, v in _OURS.items()])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=arn), "NotFound"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:sns:{re.escape(ctx.region)}:{ctx.account}:{re.escape(name)}", arn), (
        f"CreateTopic returned TopicArn {arn!r}, not the new topic's ARN"
    )
    return arn


def _role(ctx, queue_arn: str, topic_arn: str) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-ucap-r-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "pipes.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": k, "Value": v} for k, v in _OURS.items()])["Role"]["Arn"]
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"CreateRole returned Role.Arn {arn!r}, not the new role's ARN"
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    allow = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"],
         "Resource": queue_arn},
        {"Effect": "Allow", "Action": "sns:Publish", "Resource": topic_arn},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="read-queue-publish-topic", PolicyDocument=json.dumps(allow))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="read-queue-publish-topic"),
                             "NoSuchEntity"))
    return arn


def _create(ctx, **request) -> None:
    """CreatePipe, retried a bounded number of times while the new role becomes assumable."""
    pipes = ctx.client("pipes")
    name = request["Name"]
    ctx.on_cleanup(lambda: _drop(ctx, name))
    wait_s = 2.0
    for attempt in range(10):
        try:
            pipes.create_pipe(**request)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
        time.sleep(wait_s)
        wait_s = min(wait_s * 1.5, 8.0)


def _quiet(ctx, name: str) -> dict:
    """DescribePipe once no create, update, start or stop is in progress."""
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


def _drop(ctx, name: str) -> None:
    """DeletePipe outside a transition, then poll DescribePipe until NotFound."""
    pipes = ctx.client("pipes")
    deadline = time.monotonic() + 150.0
    asked = False
    while time.monotonic() < deadline:
        try:
            state = pipes.describe_pipe(Name=name)["CurrentState"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        if not asked and not state.endswith("ING"):
            try:
                pipes.delete_pipe(Name=name)
                asked = True
            except ClientError as exc:
                if exc.response["Error"]["Code"] not in ("NotFoundException", "ConflictException"):
                    raise
        time.sleep(2)
    raise AssertionError(f"pipe {name} still existed 150 s after its teardown began")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
