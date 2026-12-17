"""update-pipe-event-bus-parameters-without-source-resets-the-delivered-event-source."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-pipe-event-bus-parameters-without-source-resets-the-delivered-event-source"
GROUP = "update-semantics"
SERVICES = ["pipes"]

_CUSTOM_SOURCE = "com.example.fulfilment"
_DELIVERY_TIMEOUT_S = 240
_ROUNDS = 10


def _teardown(undo, *not_found: str):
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
    return want if left is None else max(5.0, min(want, left - 90))


def _queue(ctx, sqs, label: str) -> tuple[str, str]:
    name = ctx.unique_name(f"sim2real-ebreset-{label}-")
    url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(
        _teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), "AWS.SimpleQueueService.NonExistentQueue")
    )
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert re.fullmatch(rf"arn:[^:]+:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(name)}", arn), (
        f"QueueArn for {name} has an unexpected form: {arn!r}"
    )
    return url, arn


def _delete_pipe(pipes, name: str) -> None:
    """Delete the pipe once no change is in flight, then wait until it is gone."""
    for attempt in range(10):
        try:
            state = pipes.describe_pipe(Name=name)["CurrentState"]
            if state in ("CREATING", "UPDATING", "STARTING", "STOPPING"):
                time.sleep(min(2 ** attempt, 10))
                continue
            pipes.delete_pipe(Name=name)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "ConflictException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        try:
            pipes.describe_pipe(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"pipe {name} still present 180 s into its teardown")


def _running(ctx, pipes, name: str) -> dict:
    cap = _cap(ctx, 240.0)
    deadline = time.monotonic() + cap
    while True:
        desc = pipes.describe_pipe(Name=name)
        if desc["CurrentState"] == "RUNNING":
            return desc
        if desc["CurrentState"].endswith("FAILED"):
            raise AssertionError(f"pipe reached {desc['CurrentState']!r}: {desc.get('StateReason')!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"pipe still {desc['CurrentState']!r} after {cap:.0f} s")
        time.sleep(2)


def _event_for(ctx, sqs, url: str, marker: str) -> dict:
    """The first event at the sink whose record body carries ``marker``."""
    cap = _cap(ctx, _DELIVERY_TIMEOUT_S)
    deadline = time.monotonic() + cap
    while time.monotonic() < deadline:
        for msg in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2).get("Messages", []):
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
            event = json.loads(msg["Body"])
            if json.loads(event["detail"]["body"]).get("marker") == marker:
                return event
    raise AssertionError(f"no event carrying {marker!r} reached the sink queue in {cap:.0f} s")


@tags(
    "axis:happy-path", "cap:c1", "concern:data-plane", "concern:eventing", "concern:representation",
    "plane:control", "plane:data", "dp:api",
)
def run(ctx) -> None:
    """UpdatePipe naming only DetailType in EventBridgeEventBusParameters drops the stored Source,
    so events published afterwards carry the default source instead of the custom one.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/pipes-reference/API_UpdatePipe.html
    """
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    events = ctx.client("events")
    pipes = ctx.client("pipes")

    first_type, second_type = ctx.unique_name("order.packed-"), ctx.unique_name("order.shipped-")

    bus = ctx.unique_name("sim2real-ebreset-bus-")
    bus_arn = events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])["EventBusArn"]
    assert re.fullmatch(
        rf"arn:[^:]+:events:{re.escape(ctx.region)}:{ctx.account}:event-bus/{re.escape(bus)}", bus_arn
    ), f"CreateEventBus returned an ARN of unexpected form for {bus}: {bus_arn!r}"
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))
    rule = ctx.unique_name("sim2real-ebreset-rule-")
    rule_arn = events.put_rule(
        Name=rule, EventBusName=bus, State="ENABLED",
        EventPattern=json.dumps({"detail-type": [first_type, second_type]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["RuleArn"]
    assert re.fullmatch(
        rf"arn:[^:]+:events:{re.escape(ctx.region)}:{ctx.account}:rule/{re.escape(bus)}/{re.escape(rule)}", rule_arn
    ), f"PutRule returned an ARN of unexpected form for {rule}: {rule_arn!r}"
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule, EventBusName=bus), "ResourceNotFoundException"))

    sink_url, sink_arn = _queue(ctx, sqs, "sink")
    sqs.set_queue_attributes(QueueUrl=sink_url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"}, "Action": "sqs:SendMessage",
            "Resource": sink_arn, "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
        }],
    })})
    events.put_targets(Rule=rule, EventBusName=bus, Targets=[{"Id": "sink", "Arn": sink_arn}])
    ctx.on_cleanup(_teardown(
        lambda: events.remove_targets(Rule=rule, EventBusName=bus, Ids=["sink"]), "ResourceNotFoundException"
    ))

    src_url, src_arn = _queue(ctx, sqs, "src")

    role_name = ctx.unique_name("sim2real-ebreset-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "pipes.amazonaws.com"}, "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["Role"]["Arn"]
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(role_name)}", role_arn), (
        f"CreateRole returned an ARN of unexpected form for {role_name}: {role_arn!r}"
    )

    def _drop_role() -> None:
        _teardown(lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="pipe"), "NoSuchEntity")()
        _teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity")()

    ctx.on_cleanup(_drop_role)
    iam.put_role_policy(RoleName=role_name, PolicyName="pipe", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"],
                "Resource": src_arn,
            },
            {"Effect": "Allow", "Action": "events:PutEvents", "Resource": bus_arn},
        ],
    }))

    name = ctx.unique_name("sim2real-ebreset-")
    for attempt in range(8):
        try:
            pipes.create_pipe(
                Name=name, RoleArn=role_arn, Source=src_arn, Target=bus_arn,
                TargetParameters={"EventBridgeEventBusParameters": {"DetailType": first_type, "Source": _CUSTOM_SOURCE}},
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A just-created role can be refused until IAM propagates it.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(lambda: _delete_pipe(pipes, name))
    _running(ctx, pipes, name)

    before = ctx.unique_name("m-")
    sqs.send_message(QueueUrl=src_url, MessageBody=json.dumps({"marker": before}))
    first = _event_for(ctx, sqs, sink_url, before)
    assert (first["source"], first["detail-type"]) == (_CUSTOM_SOURCE, first_type), (
        f"before the update the event carried source {first['source']!r}, detail-type {first['detail-type']!r}"
    )

    pipes.update_pipe(
        Name=name, RoleArn=role_arn,
        TargetParameters={"EventBridgeEventBusParameters": {"DetailType": second_type}},
    )
    stored = _running(ctx, pipes, name)["TargetParameters"]["EventBridgeEventBusParameters"]
    assert stored == {"DetailType": second_type}, (
        f"after an update naming only DetailType the stored parameters are {stored!r}"
    )

    # The poller can run the earlier configuration briefly after DescribePipe reads RUNNING, so
    # records go one at a time until an event carries the updated detail-type.
    second = None
    for _ in range(_ROUNDS):
        marker = ctx.unique_name("m-")
        sqs.send_message(QueueUrl=src_url, MessageBody=json.dumps({"marker": marker}))
        event = _event_for(ctx, sqs, sink_url, marker)
        if event["detail-type"] == second_type:
            second = event
            break
        assert (event["source"], event["detail-type"]) == (_CUSTOM_SOURCE, first_type), (
            f"an event sent after the update carried source {event['source']!r}, "
            f"detail-type {event['detail-type']!r}: neither the earlier nor the updated configuration"
        )
    assert second is not None, f"none of {_ROUNDS} events sent after the update carried detail-type {second_type!r}"
    assert second["source"] == f"Pipe {name}", (
        f"after the update the event source is {second['source']!r}; the custom source should be gone"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
