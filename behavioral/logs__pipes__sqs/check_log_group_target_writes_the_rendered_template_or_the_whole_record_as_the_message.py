"""log-group-target-writes-the-rendered-template-or-the-whole-record-as-the-message."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "log-group-target-writes-the-rendered-template-or-the-whole-record-as-the-message"
GROUP = "data-format"
SERVICES = ["logs", "pipes", "sqs"]

_LABEL = {"sim2real": "pipes-logs-target"}
# An SQS MessageId is a lowercase UUID.
_MESSAGE_ID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _swallow_missing(fn, *codes: str):
    """Cleanup wrapper: only ``codes`` mean the resource is already gone; anything else raises."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return call


def _wait_for(check, label: str, limit_s: float):
    stop = time.monotonic() + limit_s
    while True:
        value = check()
        if value:
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"timed out after {limit_s:.0f}s waiting for {label}")
        time.sleep(2)


def _pipes_absent(pipes, names: list) -> None:
    """Block until DescribePipe misses every pipe in ``names`` (their deletes already ran)."""
    stop = time.monotonic() + 45
    for name in names:
        while True:
            try:
                pipes.describe_pipe(Name=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "NotFoundException":
                    break
                raise
            if time.monotonic() > stop:
                raise AssertionError(f"pipe {name} was still present 45s after teardown began")
            time.sleep(2)


def _source(sqs, ctx):
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-logsrc-"), tags=_LABEL)["QueueUrl"]
    ctx.on_cleanup(_swallow_missing(lambda u=url: sqs.delete_queue(QueueUrl=u),
                                    "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert re.fullmatch(rf"arn:[^:]+:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(url.rsplit('/', 1)[1])}",
                        arn), f"queue ARN shape: {arn!r}"
    return url, arn


def _start_pipe(pipes, ctx, made, role_arn, source_arn, group_arn, stream, template):
    name = ctx.unique_name("sim2real-xsvc-logpipe-")
    made.append(name)
    ctx.on_cleanup(_swallow_missing(lambda n=name: pipes.delete_pipe(Name=n), "NotFoundException"))
    target_params = {"CloudWatchLogsParameters": {"LogStreamName": stream}}
    if template is not None:
        target_params["InputTemplate"] = template
    for attempt in range(10):
        try:
            pipes.create_pipe(Name=name, RoleArn=role_arn, Source=source_arn, Target=group_arn,
                              SourceParameters={"SqsQueueParameters": {"BatchSize": 1}},
                              TargetParameters=target_params, Tags=_LABEL)
            break
        except ClientError as exc:
            # A role created moments ago may not yet be assumable by the pipes service.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
            time.sleep(min(2 * (attempt + 1), 10))

    def running():
        state = pipes.describe_pipe(Name=name)["CurrentState"]
        assert state not in ("CREATE_FAILED", "START_FAILED"), f"pipe {name} ended {state!r}"
        return state == "RUNNING"

    _wait_for(running, f"pipe {name} to run", 300)


def _messages(logs, group: str, stream: str) -> list:
    return [e["message"] for e in logs.get_log_events(logGroupName=group, logStreamName=stream,
                                                      startFromHead=True)["events"]]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:eventing", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A pipe into a log group writes the event payload as the log message: the rendered
    InputTemplate when one is set, else the whole SQS record, each in its configured stream.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-pipes-event-target.html
    """
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    pipes = ctx.client("pipes")

    group = ctx.unique_name("/sim2real-xsvc/pipes-target-")
    logs.create_log_group(logGroupName=group, tags=_LABEL)
    ctx.on_cleanup(_swallow_missing(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException"))
    found = [g for g in logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"] if g["logGroupName"] == group]
    assert len(found) == 1, f"DescribeLogGroups returned {len(found)} groups named as the one created"
    group_arn = found[0]["logGroupArn"]
    assert re.fullmatch(rf"arn:[^:]+:logs:{re.escape(ctx.region)}:{ctx.account}:log-group:{re.escape(group)}",
                        group_arn), f"log group ARN has an unexpected shape: {group_arn!r}"
    shaped_stream, plain_stream = "shaped", "plain"
    for stream in (shaped_stream, plain_stream):
        logs.create_log_stream(logGroupName=group, logStreamName=stream)

    shaped_url, shaped_arn = _source(sqs, ctx)
    plain_url, plain_arn = _source(sqs, ctx)

    role_name = ctx.unique_name("sim2real-xsvc-logrole-")
    trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow",
             "Principal": {"Service": "pipes.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": k, "Value": v} for k, v in _LABEL.items()])["Role"]["Arn"]
    ctx.on_cleanup(_swallow_missing(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    grants = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"],
         "Resource": [shaped_arn, plain_arn]},
        {"Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
         "Resource": [group_arn, f"{group_arn}:*"]},
    ]}
    iam.put_role_policy(RoleName=role_name, PolicyName="to-logs", PolicyDocument=json.dumps(grants))
    ctx.on_cleanup(_swallow_missing(lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="to-logs"),
                                    "NoSuchEntity"))

    made: list = []
    ctx.on_cleanup(lambda: _pipes_absent(pipes, made))
    _start_pipe(pipes, ctx, made, role_arn, shaped_arn, group_arn, shaped_stream,
                '{"order": <$.body.order>, "kind": "shaped"}')
    _start_pipe(pipes, ctx, made, role_arn, plain_arn, group_arn, plain_stream, None)

    shaped_order, plain_order = f"o-{uuid.uuid4()}", f"o-{uuid.uuid4()}"
    sqs.send_message(QueueUrl=shaped_url, MessageBody=json.dumps({"order": shaped_order}))
    plain_id = sqs.send_message(QueueUrl=plain_url, MessageBody=json.dumps({"order": plain_order}))["MessageId"]
    assert re.fullmatch(_MESSAGE_ID, plain_id), f"SendMessage MessageId shape: {plain_id!r}"

    shaped = _wait_for(lambda: _messages(logs, group, shaped_stream), "a log event in the shaped stream", 240)
    plain = _wait_for(lambda: _messages(logs, group, plain_stream), "a log event in the plain stream", 240)

    assert [json.loads(m) for m in shaped] == [{"order": shaped_order, "kind": "shaped"}], (
        f"the templated pipe's log message is not the rendered template: {shaped!r}"
    )
    assert len(plain) == 1, f"the untemplated pipe wrote {len(plain)} log events for one record"
    record = json.loads(plain[0])
    assert record.get("messageId") == plain_id, f"the log message is not the sent record: {record!r}"
    assert json.loads(record.get("body", "null")) == {"order": plain_order}, (
        f"the record body in the log message is {record.get('body')!r}"
    )
    assert record.get("eventSource") == "aws:sqs" and record.get("eventSourceARN") == plain_arn, (
        f"the log message lacks the SQS record envelope: source {record.get('eventSource')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
