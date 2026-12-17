"""update-pipe-event-bus-detail-type-over-128-characters-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-pipe-event-bus-detail-type-over-128-characters-rejected"
GROUP = "rejection"
SERVICES = ["pipes"]

_TAG = {"sim2real": "update-pipe-detail-type-bound"}
_LIMIT = 128
_SOURCE = "sim2real.detail-type-bound"
_FIRST_TYPE = "InitialType"


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:eventing", "concern:negative-classes",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """UpdatePipe refuses an event bus DetailType of 129 characters with ValidationException and
    keeps the old one; at exactly 128 it is accepted and becomes the delivered event's detail-type.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/pipes-reference/API_PipeTargetEventBridgeEventBusParameters.html
    """
    sqs = ctx.client("sqs")
    events = ctx.client("events")
    pipes = ctx.client("pipes")

    src_url, src_arn = _new_queue(ctx, "sim2real-pipe-dt-src-")
    sink_url, sink_arn = _new_queue(ctx, "sim2real-pipe-dt-sink-")

    bus = ctx.unique_name("sim2real-pipe-dt-bus-")
    bus_arn = events.create_event_bus(Name=bus, Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()])[
        "EventBusArn"]
    ctx.on_cleanup(lambda: _gone_ok(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))
    rule = ctx.unique_name("sim2real-pipe-dt-rule-")
    rule_arn = events.put_rule(Name=rule, EventBusName=bus, State="ENABLED",
                               EventPattern=json.dumps({"source": [_SOURCE]}))["RuleArn"]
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

    role_arn = _execution_role(ctx, src_arn, bus_arn)
    pipe = ctx.unique_name("sim2real-pipe-dt-")
    _create_running_pipe(
        ctx, pipe,
        RoleArn=role_arn,
        Source=src_arn,
        SourceParameters={"SqsQueueParameters": {"BatchSize": 1}},
        Target=bus_arn,
        TargetParameters={"EventBridgeEventBusParameters": {"DetailType": _FIRST_TYPE, "Source": _SOURCE}},
        DesiredState="RUNNING",
        Tags=_TAG,
    )

    too_long = "T" * (_LIMIT + 1)
    got = _refusal(lambda: pipes.update_pipe(
        Name=pipe, RoleArn=role_arn,
        TargetParameters={"EventBridgeEventBusParameters": {"DetailType": too_long, "Source": _SOURCE}}))
    want = ("ValidationException",
            f'[string "{too_long}" is too long (length: {_LIMIT + 1}, maximum allowed: {_LIMIT})]')
    assert got == want, f"a {_LIMIT + 1}-character DetailType was answered {got!r}, expected {want!r}"

    kept = _await_state(ctx, pipe, "RUNNING")
    kept_type = kept["TargetParameters"]["EventBridgeEventBusParameters"]["DetailType"]
    assert kept_type == _FIRST_TYPE, f"the refused update changed DetailType to {kept_type!r}"

    at_limit = "L" * _LIMIT
    pipes.update_pipe(
        Name=pipe, RoleArn=role_arn,
        TargetParameters={"EventBridgeEventBusParameters": {"DetailType": at_limit, "Source": _SOURCE}})
    now = _await_state(ctx, pipe, "RUNNING")
    now_type = now["TargetParameters"]["EventBridgeEventBusParameters"]["DetailType"]
    assert now_type == at_limit, f"DetailType after the {_LIMIT}-character update is {now_type!r}"

    marker = ctx.unique_name("dt-")
    sqs.send_message(QueueUrl=src_url, MessageBody=marker)
    event = json.loads(_await_body(ctx, sink_url, marker))
    assert event.get("detail-type") == at_limit, (
        f"delivered detail-type is {event.get('detail-type')!r}, expected the {_LIMIT}-character value"
    )
    assert event.get("source") == _SOURCE, f"delivered source {event.get('source')!r} != {_SOURCE!r}"
    detail = event.get("detail")
    assert isinstance(detail, dict) and detail.get("body") == marker, (
        f"event detail should be the SQS record carrying the marker, got {detail!r}"
    )


    left = ctx.time_left()
    _remove_pipe(ctx, pipe, 240.0 if left is None else max(10.0, min(240.0, left - 70.0)))

def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; succeeding is itself a failure."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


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
