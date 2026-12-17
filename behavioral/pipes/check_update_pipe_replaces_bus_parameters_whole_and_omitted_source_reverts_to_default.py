"""update-pipe-replaces-bus-parameters-whole-and-omitted-source-reverts-to-default."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-pipe-replaces-bus-parameters-whole-and-omitted-source-reverts-to-default"
GROUP = "data-plane"
SERVICES = ["pipes"]

_TAG = {"sim2real": "update-pipe-bus-parameters-whole"}
_SET_SOURCE = "sim2real.bus-params"
_SET_TYPE = "ConfiguredType"
_NEW_TYPE = "ReplacedType"


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:eventing", "concern:representation",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """UpdatePipe leaves TargetParameters alone when they are omitted, but a new
    EventBridgeEventBusParameters object replaces the old one whole: its omitted Source reverts to
    the pipe's default event source on the events the bus receives."""
    sqs = ctx.client("sqs")
    pipes = ctx.client("pipes")

    src_url, src_arn = _new_queue(ctx, "sim2real-pipe-bp-src-")
    bus_arn, sink_url = _bus_to_sink(ctx, "sim2real-pipe-bp-", {"detail": {"eventSource": ["aws:sqs"]}})
    role_arn = _execution_role(ctx, src_arn, bus_arn)

    pipe = ctx.unique_name("sim2real-pipe-bp-")
    _create_running_pipe(
        ctx, pipe,
        RoleArn=role_arn,
        Source=src_arn,
        SourceParameters={"SqsQueueParameters": {"BatchSize": 1}},
        Target=bus_arn,
        TargetParameters={"EventBridgeEventBusParameters": {"DetailType": _SET_TYPE, "Source": _SET_SOURCE}},
        DesiredState="RUNNING",
        Tags=_TAG,
    )

    pipes.update_pipe(Name=pipe, RoleArn=role_arn, Description="only the description changes")
    same = _await_state(ctx, pipe, "RUNNING")
    assert same.get("Description") == "only the description changes", (
        f"Description after the update is {same.get('Description')!r}"
    )
    kept = same["TargetParameters"]["EventBridgeEventBusParameters"]
    assert kept == {"DetailType": _SET_TYPE, "Source": _SET_SOURCE}, (
        f"an update that omitted TargetParameters changed the bus parameters to {kept!r}"
    )
    first = ctx.unique_name("bp-kept-")
    sqs.send_message(QueueUrl=src_url, MessageBody=first)
    before = json.loads(_await_body(ctx, sink_url, first))
    assert (before.get("source"), before.get("detail-type")) == (_SET_SOURCE, _SET_TYPE), (
        f"event after the description-only update has source/detail-type "
        f"{(before.get('source'), before.get('detail-type'))!r}"
    )

    pipes.update_pipe(Name=pipe, RoleArn=role_arn,
                      TargetParameters={"EventBridgeEventBusParameters": {"DetailType": _NEW_TYPE}})
    replaced = _await_state(ctx, pipe, "RUNNING")["TargetParameters"]["EventBridgeEventBusParameters"]
    assert replaced == {"DetailType": _NEW_TYPE}, (
        f"bus parameters after the partial object update are {replaced!r}, expected only the new DetailType"
    )
    second = ctx.unique_name("bp-new-")
    sqs.send_message(QueueUrl=src_url, MessageBody=second)
    after = json.loads(_await_body(ctx, sink_url, second))
    assert after.get("detail-type") == _NEW_TYPE, f"detail-type after the update is {after.get('detail-type')!r}"
    assert after.get("source") == f"Pipe {pipe}", (
        f"with Source omitted the event source is {after.get('source')!r}, expected the pipe default"
    )
    assert after.get("detail", {}).get("body") == second, f"event detail does not carry the record: {after!r}"


    left = ctx.time_left()
    _remove_pipe(ctx, pipe, 240.0 if left is None else max(10.0, min(240.0, left - 70.0)))

def _bus_to_sink(ctx, prefix: str, pattern: dict) -> tuple[str, str]:
    """An own event bus whose rule forwards matching events to an own queue: (bus ARN, sink URL)."""
    sqs = ctx.client("sqs")
    events = ctx.client("events")
    sink_url, sink_arn = _new_queue(ctx, prefix + "sink-")
    bus = ctx.unique_name(prefix + "bus-")
    bus_arn = events.create_event_bus(Name=bus, Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()])[
        "EventBusArn"]
    ctx.on_cleanup(lambda: _gone_ok(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))
    rule = ctx.unique_name(prefix + "rule-")
    rule_arn = events.put_rule(Name=rule, EventBusName=bus, State="ENABLED",
                               EventPattern=json.dumps(pattern))["RuleArn"]
    ctx.on_cleanup(lambda: _gone_ok(lambda: events.delete_rule(Name=rule, EventBusName=bus),
                                    "ResourceNotFoundException"))
    sqs.set_queue_attributes(QueueUrl=sink_url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": sink_arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}}}],
    })})
    put = events.put_targets(Rule=rule, EventBusName=bus, Targets=[{"Id": "sink", "Arn": sink_arn}])
    ctx.on_cleanup(lambda: _gone_ok(lambda: events.remove_targets(Rule=rule, EventBusName=bus, Ids=["sink"]),
                                    "ResourceNotFoundException"))
    assert put["FailedEntryCount"] == 0, f"PutTargets failed entries: {put['FailedEntries']!r}"
    return bus_arn, sink_url


def _gone_ok(call, *missing: str) -> None:
    """Run a delete; only the resource's own not-found codes count as already gone."""
    try:
        call()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in missing:
            raise


def _new_queue(ctx, prefix: str) -> tuple[str, str]:
    sqs = ctx.client("sqs")
    url = sqs.create_queue(QueueName=ctx.unique_name(prefix), tags=dict(_TAG))["QueueUrl"]
    ctx.on_cleanup(lambda u=url: _gone_ok(lambda: sqs.delete_queue(QueueUrl=u),
                                          "AWS.SimpleQueueService.NonExistentQueue",
                                          "QueueDoesNotExist"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert arn.endswith(":" + url.rsplit("/", 1)[-1]), f"queue ARN {arn!r} does not end in the queue name"
    return url, arn


def _execution_role(ctx, src_arn: str, bus_arn: str) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-pipe-dt-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "pipes.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _gone_ok(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Resource": src_arn,
         "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"]},
        {"Effect": "Allow", "Resource": bus_arn, "Action": "events:PutEvents"},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="source-and-bus", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(lambda: _gone_ok(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="source-and-bus"), "NoSuchEntity"))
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
    """Delete the pipe and wait until DescribePipe reports it gone, so its role and bus outlive it."""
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
    """Receive from the sink until the message carrying ``marker`` arrives; return its body."""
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
    raise AssertionError(f"nothing carrying {marker!r} reached the sink in {budget:.0f}s; others {others!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
