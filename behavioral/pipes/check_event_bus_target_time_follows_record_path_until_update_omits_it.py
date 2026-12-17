"""event-bus-target-time-follows-record-path-until-update-omits-it."""
from __future__ import annotations

import json
import time
import uuid
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "event-bus-target-time-follows-record-path-until-update-omits-it"
GROUP = "data-plane"
SERVICES = ["pipes"]

_TAG = {"sim2real": CHECK}
_SOURCE = "sim2real.pipes.clock"
_DETAIL_TYPE = "ClockProbe"
_STAMP = "2001-02-03T04:05:06Z"
_PIPE_GONE = "NotFoundException"
_QUEUE_GONE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")


def _teardown(undo, *not_found: str):
    """A cleanup that tolerates only the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _cap(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 30.0))


def _queue(ctx, prefix: str) -> tuple[str, str]:
    sqs = ctx.client("sqs")
    url = sqs.create_queue(QueueName=ctx.unique_name(prefix), tags=dict(_TAG))["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), *_QUEUE_GONE))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return url, arn


def _pipe_state(pipes, name: str, wanted: set[str], budget_s: float) -> str:
    """Poll DescribePipe until CurrentState is one of ``wanted``; raise on a failed state or timeout."""
    deadline = time.monotonic() + budget_s
    state = None
    while True:
        state = pipes.describe_pipe(Name=name)["CurrentState"]
        if state in wanted:
            return state
        if state.endswith("FAILED"):
            raise AssertionError(f"pipe reached {state!r} while waiting for {sorted(wanted)!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"pipe still {state!r} after {budget_s:.0f}s, wanted {sorted(wanted)!r}")
        time.sleep(2)


def _settled_without_time(pipes, name: str, budget_s: float) -> dict:
    """Poll until the pipe is RUNNING and its bus parameters no longer carry Time."""
    deadline = time.monotonic() + budget_s
    while True:
        desc = pipes.describe_pipe(Name=name)
        params = desc["TargetParameters"]["EventBridgeEventBusParameters"]
        if desc["CurrentState"] == "RUNNING" and "Time" not in params:
            return params
        if desc["CurrentState"].endswith("FAILED") or time.monotonic() > deadline:
            raise AssertionError(
                f"after an update without Time the pipe is {desc['CurrentState']!r} with "
                f"Time={params.get('Time')!r}"
            )
        time.sleep(2)


def _drop_pipe(pipes, name: str) -> None:
    """Delete the pipe and wait until DescribePipe no longer finds it."""
    try:
        pipes.delete_pipe(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == _PIPE_GONE:
            return
        raise
    deadline = time.monotonic() + 50
    while True:
        try:
            pipes.describe_pipe(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == _PIPE_GONE:
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"pipe {name} still present 50s after DeletePipe")
        time.sleep(2)


def _await_event(ctx, sqs, url: str, marker: str) -> tuple[dict, int]:
    """The bus event carrying ``marker`` and the sink message's SentTimestamp (ms)."""
    deadline = time.monotonic() + _cap(ctx, 180.0)
    while True:
        got = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5,
            MessageSystemAttributeNames=["SentTimestamp"],
        ).get("Messages", [])
        for msg in got:
            event = json.loads(msg["Body"])
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
            if json.loads(event["detail"]["body"]).get("marker") == marker:
                return event, int(msg["Attributes"]["SentTimestamp"])
        if time.monotonic() > deadline:
            raise AssertionError(f"no bus event carrying marker {marker!r} reached the sink queue")


def _bus_params(with_time: bool) -> dict:
    params = {"Source": _SOURCE, "DetailType": _DETAIL_TYPE}
    if with_time:
        params["Time"] = "$.body.stamp"
    return {"EventBridgeEventBusParameters": params}


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:eventing", "dp:api", "plane:data")
def run(ctx) -> None:
    """An event-bus target stamps each event with the record field its Time path names; once an
    update omits Time, the event time is the PutEvents time, between the source and sink sends.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/pipes-reference/API_PipeTargetEventBridgeEventBusParameters.html
    """
    sqs = ctx.client("sqs")
    events = ctx.client("events")
    iam = ctx.client("iam")
    pipes = ctx.client("pipes")

    src_url, src_arn = _queue(ctx, "sim2real-pipes-clk-src-")
    sink_url, sink_arn = _queue(ctx, "sim2real-pipes-clk-sink-")

    bus = ctx.unique_name("sim2real-pipes-clk-bus-")
    bus_arn = events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])["EventBusArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))
    rule = ctx.unique_name("sim2real-pipes-clk-rule-")
    rule_arn = events.put_rule(
        Name=rule, EventBusName=bus, State="ENABLED",
        EventPattern=json.dumps({"source": [_SOURCE], "detail-type": [_DETAIL_TYPE]}),
    )["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule, EventBusName=bus),
                             "ResourceNotFoundException"))
    sqs.set_queue_attributes(QueueUrl=sink_url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sqs:SendMessage", "Resource": sink_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
        }],
    })})
    events.put_targets(Rule=rule, EventBusName=bus, Targets=[{"Id": "sink", "Arn": sink_arn}])
    ctx.on_cleanup(_teardown(lambda: events.remove_targets(Rule=rule, EventBusName=bus, Ids=["sink"]),
                             "ResourceNotFoundException"))

    role = ctx.unique_name("sim2real-pipes-clk-role-")
    role_arn = iam.create_role(
        RoleName=role, Tags=[{"Key": "sim2real", "Value": CHECK}],
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "pipes.amazonaws.com"}, "Action": "sts:AssumeRole",
        }]}),
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="queue-to-bus", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Resource": src_arn,
             "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"]},
            {"Effect": "Allow", "Action": "events:PutEvents", "Resource": bus_arn},
        ],
    }))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="queue-to-bus"),
                             "NoSuchEntity"))

    name = ctx.unique_name("sim2real-pipes-clk-")
    create = dict(
        Name=name, RoleArn=role_arn, Source=src_arn, Target=bus_arn, DesiredState="RUNNING",
        SourceParameters={"SqsQueueParameters": {"BatchSize": 1}},
        TargetParameters=_bus_params(with_time=True), Tags=dict(_TAG),
    )
    # A new role is refused as unassumable until IAM propagates it; retry that alone, bounded.
    for attempt in range(10):
        try:
            pipes.create_pipe(**create)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(lambda: _drop_pipe(pipes, name))
    _pipe_state(pipes, name, {"RUNNING"}, _cap(ctx, 240.0))

    first = f"clk-{uuid.uuid4().hex}"
    sqs.send_message(QueueUrl=src_url, MessageBody=json.dumps({"marker": first, "stamp": _STAMP}))
    event, _ = _await_event(ctx, sqs, sink_url, first)
    assert event.get("time") == _STAMP, (
        f"with Time=$.body.stamp the event time was {event.get('time')!r}, expected {_STAMP!r}; "
        f"event {json.dumps(event)[:200]}"
    )

    pipes.update_pipe(Name=name, RoleArn=role_arn, DesiredState="RUNNING",
                      TargetParameters=_bus_params(with_time=False))
    kept = _settled_without_time(pipes, name, _cap(ctx, 240.0))
    assert kept.get("Source") == _SOURCE, f"the updated pipe reports Source={kept.get('Source')!r}"

    second = f"clk-{uuid.uuid4().hex}"
    sqs.send_message(QueueUrl=src_url, MessageBody=json.dumps({"marker": second, "stamp": _STAMP}))
    event, sink_sent_ms = _await_event(ctx, sqs, sink_url, second)
    stamp = event.get("time")
    assert stamp != _STAMP, "after the update omitted Time the event still carried the record's stamp"
    published = datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()
    src_sent_ms = int(event["detail"]["attributes"]["SentTimestamp"])
    # The event time has whole-second precision, so the bounds are compared at that precision.
    assert src_sent_ms // 1000 <= published, (
        f"event time {stamp!r} is before the source record was sent ({src_sent_ms} ms)"
    )
    assert published <= -(-sink_sent_ms // 1000), (
        f"event time {stamp!r} is after the bus delivered it to the sink ({sink_sent_ms} ms)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
