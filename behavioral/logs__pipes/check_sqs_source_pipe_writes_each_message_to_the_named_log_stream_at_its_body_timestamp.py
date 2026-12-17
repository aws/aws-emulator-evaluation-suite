"""sqs-source-pipe-writes-each-message-to-the-named-log-stream-at-its-body-timestamp."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sqs-source-pipe-writes-each-message-to-the-named-log-stream-at-its-body-timestamp"
GROUP = "cross-service"
SERVICES = ["logs", "pipes"]

_TAG = {"sim2real": "logs-pipe-target"}
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "pipes.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait(ctx, what: str, probe, cap_s: float):
    """Poll ``probe()`` until it returns something truthy, within cap_s and the run's time left."""
    deadline = time.monotonic() + min(cap_s, max((ctx.time_left() or 900.0) - 20, 5))
    while True:
        got = probe()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}")
        time.sleep(2)


def _pipe_state(pipes, name: str):
    try:
        return pipes.describe_pipe(Name=name)["CurrentState"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return "GONE"
        raise


def _delete_pipe(ctx, pipes, name: str) -> None:
    """Delete the pipe and wait until it no longer exists, so its role outlives it."""
    try:
        pipes.delete_pipe(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise
    _wait(ctx, f"pipe {name} to be deleted", lambda: _pipe_state(pipes, name) == "GONE", 240)


def _delete_role(iam, role: str, policy: str) -> None:
    _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName=policy), "NoSuchEntity")()
    _teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity")()


def _stream_events(logs, group: str, stream: str) -> list:
    out, token = [], None
    while True:
        kw = {"logGroupName": group, "logStreamName": stream, "startFromHead": True}
        if token:
            kw["nextToken"] = token
        page = logs.get_log_events(**kw)
        out.extend(page["events"])
        if page.get("nextForwardToken") in (None, token):
            return out
        token = page["nextForwardToken"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:eventing", "dp:api", "plane:data")
def run(ctx) -> None:
    """A pipe to a log group writes each source message into the configured LogStreamName, stamped
    with the epoch-millisecond value its Timestamp path selects from the message body.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-pipes-event-target.html
    """
    sqs = ctx.client("sqs")
    logs = ctx.client("logs")
    iam = ctx.client("iam")
    pipes = ctx.client("pipes")

    queue = ctx.unique_name("sim2real-xsvc-lgsrc-")[:80]
    url = sqs.create_queue(QueueName=queue, tags=_TAG)["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]

    group = ctx.unique_name("sim2real-xsvc-lgtgt-")
    logs.create_log_group(logGroupName=group, tags=_TAG)
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    stream = "orders-stream"
    logs.create_log_stream(logGroupName=group, logStreamName=stream)
    group_arn = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"][0]["logGroupArn"]

    role = ctx.unique_name("sim2real-xsvc-lgrole-")[:64]
    policy = "pipe-access"
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _delete_role(iam, role, policy))
    iam.put_role_policy(RoleName=role, PolicyName=policy, PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Resource": queue_arn,
             "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"]},
            {"Effect": "Allow", "Resource": f"{group_arn}:*",
             "Action": ["logs:CreateLogStream", "logs:PutLogEvents"]},
        ],
    }))

    pipe = ctx.unique_name("sim2real-xsvc-lgpipe-")[:64]
    params = {"LogStreamName": stream, "Timestamp": "$.body.occurredAt"}
    for attempt in range(8):  # the new role can take a few seconds to become assumable
        try:
            pipes.create_pipe(
                Name=pipe, RoleArn=role_arn, Source=queue_arn, Target=group_arn,
                SourceParameters={"SqsQueueParameters": {"BatchSize": 1}},
                TargetParameters={"CloudWatchLogsParameters": params}, Tags=_TAG,
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 3))
    ctx.on_cleanup(lambda: _delete_pipe(ctx, pipes, pipe))
    state = _wait(ctx, "the pipe to settle", lambda: (
        s if (s := _pipe_state(pipes, pipe)) in ("RUNNING", "CREATE_FAILED", "STOPPED") else None
    ), 300)
    assert state == "RUNNING", f"the pipe settled in {state!r}, expected RUNNING"
    echoed = pipes.describe_pipe(Name=pipe)["TargetParameters"].get("CloudWatchLogsParameters")
    assert echoed == params, f"DescribePipe echoed CloudWatchLogsParameters {echoed!r}, sent {params!r}"

    # Event times an hour and two hours back: never the delivery time the pipe would stamp otherwise.
    now_ms = int(time.time() * 1000)
    # Sent oldest first, each once the one before it is in the stream, so stream order is time order.
    sent = {"earlier": now_ms - 7_200_000, "later": now_ms - 3_600_000}
    events: list = []
    for count, (label, at) in enumerate(sent.items(), start=1):
        sqs.send_message(QueueUrl=url, MessageBody=json.dumps({"label": label, "occurredAt": at}))
        try:
            events = _wait(ctx, f"{count} message(s) in the configured log stream", lambda n=count: (
                evs if len(evs := _stream_events(logs, group, stream)) >= n else None
            ), 240)
        except AssertionError as exc:
            depth = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["All"])["Attributes"]
            raise AssertionError(
                f"{exc}: the stream held {len(_stream_events(logs, group, stream))} event(s); queue "
                f"visible={depth.get('ApproximateNumberOfMessages')!r} "
                f"in flight={depth.get('ApproximateNumberOfMessagesNotVisible')!r}"
            ) from None
    by_label = {}
    for ev in events:
        record = json.loads(ev["message"])
        body = record["body"]
        body = json.loads(body) if isinstance(body, str) else body
        by_label[body["label"]] = (ev["timestamp"], record)
    assert set(by_label) == set(sent) and len(events) == 2, (
        f"the stream held {len(events)} event(s) for labels {sorted(by_label)!r}, "
        f"expected exactly one each for {sorted(sent)!r}"
    )
    for label, at in sent.items():
        stamped, record = by_label[label]
        assert stamped == at, (
            f"the {label} message was stamped {stamped!r}, expected its occurredAt {at!r}"
        )
        assert record.get("eventSourceARN") == queue_arn and record.get("eventSource") == "aws:sqs", (
            f"the {label} log message is not the SQS record from the source queue: {record!r}"
        )

    streams = [s["logStreamName"] for s in logs.describe_log_streams(logGroupName=group)["logStreams"]]
    assert streams == [stream], f"the log group holds streams {streams!r}, expected only {stream!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
