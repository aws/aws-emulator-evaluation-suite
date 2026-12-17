"""update-pipe-empty-input-template-restores-the-raw-source-record."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-pipe-empty-input-template-restores-the-raw-source-record"
GROUP = "data-plane"
SERVICES = ["pipes"]

_TAG = {"sim2real": "update-pipe-empty-input-template"}
_TEMPLATE = '{"wrapped": "<$.body>", "kind": "templated"}'


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:data-plane", "concern:representation",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """UpdatePipe with TargetParameters.InputTemplate set to "" removes the template: DescribePipe
    no longer reports one and the target queue receives the untransformed SQS record again.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/pipes-reference/API_PipeTargetParameters.html
    """
    sqs = ctx.client("sqs")
    pipes = ctx.client("pipes")

    src_url, src_arn = _new_queue(ctx, "sim2real-pipe-tpl-src-")
    dst_url, dst_arn = _new_queue(ctx, "sim2real-pipe-tpl-dst-")
    role_arn = _execution_role(ctx, src_arn, dst_arn)

    pipe = ctx.unique_name("sim2real-pipe-tpl-")
    _create_running_pipe(
        ctx, pipe,
        RoleArn=role_arn,
        Source=src_arn,
        SourceParameters={"SqsQueueParameters": {"BatchSize": 1}},
        Target=dst_arn,
        TargetParameters={"InputTemplate": _TEMPLATE},
        DesiredState="RUNNING",
        Tags=_TAG,
    )

    first = ctx.unique_name("tpl-on-")
    sqs.send_message(QueueUrl=src_url, MessageBody=first)
    templated = json.loads(_await_body(ctx, dst_url, first))
    assert templated == {"wrapped": first, "kind": "templated"}, (
        f"with the template set the target should get the rendered template, got {templated!r}"
    )

    upd = pipes.update_pipe(Name=pipe, RoleArn=role_arn, TargetParameters={"InputTemplate": ""})
    assert upd["Name"] == pipe, f"UpdatePipe answered for {upd.get('Name')!r}, not {pipe!r}"
    desc = _await_state(ctx, pipe, "RUNNING")
    target_params = desc.get("TargetParameters", {})
    assert "InputTemplate" not in target_params, (
        f"after an empty InputTemplate update DescribePipe still reports TargetParameters {target_params!r}"
    )

    second = ctx.unique_name("tpl-off-")
    sent = sqs.send_message(QueueUrl=src_url, MessageBody=second)
    record = json.loads(_await_body(ctx, dst_url, second))
    assert isinstance(record, dict), f"the target payload should be the SQS record object, got {record!r}"
    assert "wrapped" not in record and "kind" not in record, (
        f"the removed template still shaped the payload: {record!r}"
    )
    assert record.get("body") == second, f"record body {record.get('body')!r} != {second!r}"
    assert record.get("messageId") == sent["MessageId"], (
        f"record messageId {record.get('messageId')!r} is not the id SendMessage returned"
    )
    assert record.get("eventSource") == "aws:sqs", f"record eventSource {record.get('eventSource')!r}"
    assert record.get("eventSourceARN") == src_arn, "record eventSourceARN does not name the source queue"


    left = ctx.time_left()
    _remove_pipe(ctx, pipe, 240.0 if left is None else max(10.0, min(240.0, left - 70.0)))

def _new_queue(ctx, prefix: str) -> tuple[str, str]:
    sqs = ctx.client("sqs")
    url = sqs.create_queue(QueueName=ctx.unique_name(prefix), tags=dict(_TAG))["QueueUrl"]
    ctx.on_cleanup(lambda u=url: _gone_ok(lambda: sqs.delete_queue(QueueUrl=u),
                                          "AWS.SimpleQueueService.NonExistentQueue",
                                          "QueueDoesNotExist"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert arn.endswith(":" + url.rsplit("/", 1)[-1]), f"queue ARN {arn!r} does not end in the queue name"
    return url, arn


def _gone_ok(call, *missing: str) -> None:
    """Run a delete; only the resource's own not-found codes count as already gone."""
    try:
        call()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in missing:
            raise


def _execution_role(ctx, src_arn: str, dst_arn: str) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-pipe-tpl-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "pipes.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _gone_ok(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Resource": src_arn,
         "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"]},
        {"Effect": "Allow", "Resource": dst_arn, "Action": "sqs:SendMessage"},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="queues", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(lambda: _gone_ok(lambda: iam.delete_role_policy(RoleName=name, PolicyName="queues"),
                                    "NoSuchEntity"))
    return arn


def _create_running_pipe(ctx, name: str, **params) -> None:
    """CreatePipe, retried a bounded number of times while the new role propagates."""
    pipes = ctx.client("pipes")
    for attempt in range(10):
        try:
            pipes.create_pipe(Name=name, **params)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
            time.sleep(min(2 * (attempt + 1), 10))
    ctx.on_cleanup(lambda: _remove_pipe(ctx, name, 45.0))
    _await_state(ctx, name, "RUNNING")


def _remove_pipe(ctx, name: str, wait_for: float) -> None:
    """Delete the pipe and wait until DescribePipe reports it gone, so its role outlives it."""
    pipes = ctx.client("pipes")
    for attempt in range(6):
        try:
            pipes.delete_pipe(Name=name)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "ConflictException" or attempt == 5:
                raise
            time.sleep(min(2 ** attempt, 10))
    deadline = time.monotonic() + wait_for
    while time.monotonic() < deadline:
        try:
            pipes.describe_pipe(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"pipe {name} still described {wait_for:.0f}s after DeletePipe")


def _await_state(ctx, name: str, state: str) -> dict:
    pipes = ctx.client("pipes")
    left = ctx.time_left()
    budget = 240.0 if left is None else max(10.0, min(240.0, left - 60.0))
    deadline = time.monotonic() + budget
    seen = None
    while True:
        desc = pipes.describe_pipe(Name=name)
        seen = desc["CurrentState"]
        if seen == state:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"pipe {name} did not reach {state} in {budget:.0f}s; last {seen!r}")
        time.sleep(2)


def _await_body(ctx, url: str, marker: str) -> str:
    """Receive from the target until the message carrying ``marker`` arrives; return its body."""
    sqs = ctx.client("sqs")
    left = ctx.time_left()
    budget = 180.0 if left is None else max(10.0, min(180.0, left - 60.0))
    deadline = time.monotonic() + budget
    others: list[str] = []
    while time.monotonic() < deadline:
        for msg in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                       WaitTimeSeconds=5).get("Messages", []):
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
            if marker in msg["Body"]:
                return msg["Body"]
            others.append(msg["Body"][:160])
    raise AssertionError(f"nothing carrying {marker!r} reached the target in {budget:.0f}s; others {others!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
