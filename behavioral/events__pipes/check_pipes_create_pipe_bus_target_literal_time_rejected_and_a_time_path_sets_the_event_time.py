"""pipes-create-pipe-bus-target-literal-time-rejected-and-a-time-path-sets-the-event-time."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pipes-create-pipe-bus-target-literal-time-rejected-and-a-time-path-sets-the-event-time"
GROUP = "data-plane"
SERVICES = ["events", "pipes"]

_LABEL = {"sim2real": CHECK}
_NOT_A_QUEUE = "AWS.SimpleQueueService.NonExistentQueue"
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _shaped(value, pattern: str, what: str) -> str:
    """``value`` when it fully matches ``pattern``, so a captured id is graded where it is read."""
    assert isinstance(value, str) and re.fullmatch(pattern, value), f"{what} {value!r} does not match {pattern!r}"
    return value
# The JsonPath pattern the Time member is declared with.
_TIME_PATH_PATTERN = r"^\$(\.[\w/_-]+(\[(\d+|\*)\])*)*$"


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


def _cap(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 30.0))


def _queue(ctx, stem: str) -> tuple[str, str]:
    sqs = ctx.client("sqs")
    name = ctx.unique_name(stem)
    url = sqs.create_queue(QueueName=name, tags=dict(_LABEL))["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), _NOT_A_QUEUE))
    _shaped(url, rf"https?://[^/]+/{ctx.account}/{re.escape(name)}", "QueueUrl")
    arn = _shaped(
        sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"],
        rf"arn:[^:]+:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(name)}",
        "QueueArn",
    )
    return url, arn


def _bus_forwarding_to(ctx, pattern: dict) -> tuple[str, str]:
    """A bus of the check's own whose one rule forwards matching events to a fresh queue."""
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    bus = ctx.unique_name("sim2real-xsvc-clk-bus-")
    bus_arn = events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])["EventBusArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))
    _shaped(bus_arn, rf"arn:[^:]+:events:{re.escape(ctx.region)}:{ctx.account}:event-bus/{re.escape(bus)}", "EventBusArn")
    rule = ctx.unique_name("sim2real-xsvc-clk-rule-")
    rule_arn = events.put_rule(
        Name=rule, EventBusName=bus, EventPattern=json.dumps(pattern), State="ENABLED"
    )["RuleArn"]
    ctx.on_cleanup(
        _teardown(lambda: events.delete_rule(Name=rule, EventBusName=bus), "ResourceNotFoundException")
    )
    _shaped(
        rule_arn,
        rf"arn:[^:]+:events:{re.escape(ctx.region)}:{ctx.account}:rule/{re.escape(bus)}/{re.escape(rule)}",
        "RuleArn",
    )
    sink_url, sink_arn = _queue(ctx, "sim2real-xsvc-clk-sink-")
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "events.amazonaws.com"},
                "Action": "sqs:SendMessage",
                "Resource": sink_arn,
                "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
            }
        ],
    }
    sqs.set_queue_attributes(QueueUrl=sink_url, Attributes={"Policy": json.dumps(policy)})
    events.put_targets(Rule=rule, EventBusName=bus, Targets=[{"Id": "drain", "Arn": sink_arn}])
    ctx.on_cleanup(
        _teardown(
            lambda: events.remove_targets(Rule=rule, EventBusName=bus, Ids=["drain"]),
            "ResourceNotFoundException",
        )
    )
    return bus_arn, sink_url


def _pipe_role(ctx, source_arn: str, bus_arn: str) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-clk-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "pipes.amazonaws.com"}, "Action": "sts:AssumeRole"}
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    _shaped(arn, rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(name)}", "Role Arn")
    grants = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"],
                "Resource": source_arn,
            },
            {"Effect": "Allow", "Action": "events:PutEvents", "Resource": bus_arn},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="read-source-put-bus", PolicyDocument=json.dumps(grants))
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="read-source-put-bus"), "NoSuchEntity"
        )
    )
    return arn


def _refusal(fn) -> tuple[str, str]:
    """(Error.Code, Error.Message) ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _remove_pipe(ctx, name: str) -> None:
    """Delete the pipe and wait until it no longer describes, so its role outlives it."""
    pipes = ctx.client("pipes")
    deadline = time.monotonic() + _cap(ctx, 240.0)
    attempts = 0
    while True:
        try:
            pipes.delete_pipe(Name=name)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            attempts += 1
            if code != "ConflictException" or attempts >= 10 or time.monotonic() > deadline:
                raise
            time.sleep(min(2.0 * attempts, 10.0))
    while time.monotonic() < deadline:
        try:
            pipes.describe_pipe(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"pipe {name!r} still described after DeletePipe")


def _start_pipe(ctx, **kwargs) -> None:
    """CreatePipe, retrying only while the new role is not yet assumable, then wait for RUNNING."""
    pipes = ctx.client("pipes")
    name = kwargs["Name"]
    for attempt in range(10):
        try:
            pipes.create_pipe(**kwargs)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
            time.sleep(min(2.0 * (attempt + 1), 10.0))
    ctx.on_cleanup(lambda: _remove_pipe(ctx, name))
    deadline = time.monotonic() + _cap(ctx, 240.0)
    state = None
    while time.monotonic() < deadline:
        state = pipes.describe_pipe(Name=name)["CurrentState"]
        if state == "RUNNING":
            return
        assert state in ("CREATING", "STARTING"), f"pipe {name!r} went to {state!r} instead of RUNNING"
        time.sleep(2)
    raise AssertionError(f"pipe {name!r} never reached RUNNING; last state {state!r}")


def _collect(ctx, url: str, markers: set[str], budget_s: float) -> dict[str, dict]:
    """Receive from ``url`` until an event for every marker arrived; events keyed by marker."""
    sqs = ctx.client("sqs")
    found: dict[str, dict] = {}
    deadline = time.monotonic() + _cap(ctx, budget_s)
    while time.monotonic() < deadline and set(found) != markers:
        for msg in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5).get(
            "Messages", []
        ):
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
            for marker in markers:
                if marker in msg["Body"]:
                    found.setdefault(marker, json.loads(msg["Body"]))
    assert set(found) == markers, f"events arrived for {sorted(found)!r}, expected {sorted(markers)!r}"
    return found


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:eventing", "concern:negative-classes", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """CreatePipe refuses a bus target Time that is a literal timestamp rather than a JSON path and
    creates no pipe; the neighbour path $.body.at sets each published event's time from the record.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/pipes-reference/API_PipeTargetEventBridgeEventBusParameters.html
    """
    sqs = ctx.client("sqs")
    pipes = ctx.client("pipes")
    origin = f"sim2real.clk{uuid.uuid4().hex[:10]}"
    bus_arn, sink_url = _bus_forwarding_to(ctx, {"source": [origin]})
    src_url, src_arn = _queue(ctx, "sim2real-xsvc-clk-src-")
    role_arn = _pipe_role(ctx, src_arn, bus_arn)
    stamp = "2026-03-04T05:06:07Z"

    def pipe_with(name: str, when: str) -> dict:
        bus_params = {"Source": origin, "DetailType": "Clocked", "Time": when}
        return {
            "Name": name,
            "RoleArn": role_arn,
            "Source": src_arn,
            "SourceParameters": {"SqsQueueParameters": {"BatchSize": 1}},
            "Target": bus_arn,
            "TargetParameters": {"EventBridgeEventBusParameters": bus_params},
            "DesiredState": "RUNNING",
            "Tags": dict(_LABEL),
        }

    refused = ctx.unique_name("sim2real-xsvc-clk-no-")
    ctx.on_cleanup(lambda: _remove_pipe(ctx, refused))
    code, message = _refusal(lambda: pipes.create_pipe(**pipe_with(refused, stamp)))
    assert code == "ValidationException", f"a literal Time was refused with {code!r}: {message!r}"
    expected = f'[ECMA 262 regex "{_TIME_PATH_PATTERN}" does not match input string "{stamp}"]'
    assert message == expected, f"refusal message was {message!r}, expected {expected!r}"
    missing, _ = _refusal(lambda: pipes.describe_pipe(Name=refused))
    assert missing == "NotFoundException", f"describing the refused pipe answered {missing!r}"

    accepted = ctx.unique_name("sim2real-xsvc-clk-ok-")
    _start_pipe(ctx, **pipe_with(accepted, "$.body.at"))
    marker = uuid.uuid4().hex
    sqs.send_message(QueueUrl=src_url, MessageBody=json.dumps({"marker": marker, "at": stamp}))
    event = _collect(ctx, sink_url, {marker}, 180.0)[marker]
    assert event["time"] == stamp, f"the event time {event['time']!r} is not the record's at {stamp!r}"
    assert event["source"] == origin, f"the pipe published source {event['source']!r}, expected {origin!r}"

    _remove_pipe(ctx, accepted)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
