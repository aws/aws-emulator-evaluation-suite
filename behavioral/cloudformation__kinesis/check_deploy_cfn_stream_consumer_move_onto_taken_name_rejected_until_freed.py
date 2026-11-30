"""deploy-cfn-stream-consumer-move-onto-taken-name-rejected-until-freed."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-stream-consumer-move-onto-taken-name-rejected-until-freed"
GROUP = "deploy"
SERVICES = ["cloudformation", "kinesis"]

_DONE = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "UPDATE_COMPLETE", "UPDATE_FAILED", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
})


def _wait_budget(ctx, reserve_s: float, default_s: float = 900.0) -> float:
    """The time left less ``reserve_s`` for the steps after a wait, but never under half the time left."""
    left = ctx.time_left()
    left = default_s if left is None else left
    return max(left - reserve_s, left / 2)


def _body(source: str, target: str, consumer: str, reads: str) -> str:
    """Source and target one-shard streams; the consumer reads the stream ``reads`` names."""
    def stream(name):
        return {"Type": "AWS::Kinesis::Stream", "Properties": {
            "Name": name, "ShardCount": 1, "Tags": [{"Key": "sim2real", "Value": CHECK}]}}

    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Source": stream(source),
            "Target": stream(target),
            "Fanout": {"Type": "AWS::Kinesis::StreamConsumer", "Properties": {
                "ConsumerName": consumer, "StreamARN": {"Fn::GetAtt": [reads, "Arn"]}}},
        },
    })


def _until_done(cf, stack_id: str, budget_s: float) -> str:
    deadline = time.monotonic() + budget_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in _DONE:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _tear_down_stack(cf, stack_id: str) -> None:
    """Delete the stack once any operation in flight ends; raise unless DELETE_COMPLETE."""
    if _until_done(cf, stack_id, 600) == "DELETE_COMPLETE":
        return
    cf.delete_stack(StackName=stack_id)
    final = _until_done(cf, stack_id, 600)
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {final!r}")


def _consumer_gone(kinesis, consumer_arn: str) -> None:
    """Deregister a consumer the check registered itself and wait until it is no longer described."""
    try:
        kinesis.deregister_stream_consumer(ConsumerARN=consumer_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 120
    while True:
        try:
            kinesis.describe_stream_consumer(ConsumerARN=consumer_arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("deregistered consumer still described after 120s")
        time.sleep(2)


def _fanout_arn(cf, stack_id: str) -> str:
    return cf.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="Fanout"
    )["StackResourceDetail"]["PhysicalResourceId"]


def _consumers(kinesis, stream_arn: str) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    for page in kinesis.get_paginator("list_stream_consumers").paginate(StreamARN=stream_arn):
        found.extend((c["ConsumerName"], c["ConsumerARN"]) for c in page["Consumers"])
    return found


def _active_consumer(kinesis, consumer_arn: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        desc = kinesis.describe_stream_consumer(ConsumerARN=consumer_arn)["ConsumerDescription"]
        if desc["ConsumerStatus"] == "ACTIVE":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"consumer still {desc['ConsumerStatus']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _fanout_failures(cf, stack_id: str) -> list[tuple[str, str]]:
    """(ResourceStatus, HandlerErrorCode) of each failed Fanout event, oldest first."""
    found: list[tuple[str, str]] = []
    for page in cf.get_paginator("describe_stack_events").paginate(StackName=stack_id):
        for event in page["StackEvents"]:
            if event["LogicalResourceId"] == "Fanout" and event["ResourceStatus"].endswith("_FAILED"):
                handler = re.search(r"HandlerErrorCode: (\w+)", event.get("ResourceStatusReason", ""))
                found.append((event["ResourceStatus"], handler.group(1) if handler else ""))
    return found[::-1]


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {sorted(result)!r}")


def _is_consumer_arn(ctx, arn: str, stream: str, consumer: str) -> bool:
    """A consumer ARN: its stream and name, then the registration epoch seconds."""
    pattern = (rf"arn:aws:kinesis:{re.escape(ctx.region)}:{ctx.account}:stream/{re.escape(stream)}"
               rf"/consumer/{re.escape(consumer)}:[0-9]+")
    return re.fullmatch(pattern, arn) is not None


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """The claim is the stack rollback: moving a StreamConsumer onto a stream where its name is taken
    fails the replacement as AlreadyExists and rolls back, keeping the original consumer; once the
    name is freed the identical update succeeds.
    """
    cf = ctx.client("cloudformation")
    kinesis = ctx.client("kinesis")
    source = ctx.unique_name("sim2real-mvsrc-")
    target = ctx.unique_name("sim2real-mvdst-")
    consumer = ctx.unique_name("sim2real-mvc-")

    stack_id = cf.create_stack(
        StackName=ctx.unique_name("sim2real-mv-stack-"),
        TemplateBody=_body(source, target, consumer, "Source"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda: _tear_down_stack(cf, stack_id))
    status = _until_done(cf, stack_id, min(600.0, _wait_budget(ctx, 400)))
    assert status == "CREATE_COMPLETE", f"stack create ended {status!r}"

    source_arn = kinesis.describe_stream_summary(StreamName=source)["StreamDescriptionSummary"]["StreamARN"]
    target_arn = kinesis.describe_stream_summary(StreamName=target)["StreamDescriptionSummary"]["StreamARN"]
    original = _fanout_arn(cf, stack_id)
    assert _is_consumer_arn(ctx, original, source, consumer), (
        "the deployed Fanout physical id is not a consumer ARN for the source stream and consumer name"
    )

    squatter = kinesis.register_stream_consumer(
        StreamARN=target_arn, ConsumerName=consumer
    )["Consumer"]["ConsumerARN"]
    ctx.on_cleanup(lambda: _consumer_gone(kinesis, squatter))
    _active_consumer(kinesis, squatter, 120)

    moved = _body(source, target, consumer, "Target")
    cf.update_stack(StackName=stack_id, TemplateBody=moved)
    status = _until_done(cf, stack_id, min(600.0, _wait_budget(ctx, 300)))
    assert status == "UPDATE_ROLLBACK_COMPLETE", (
        f"moving the consumer onto a taken name ended {status!r}, expected UPDATE_ROLLBACK_COMPLETE"
    )
    failures = _fanout_failures(cf, stack_id)
    assert failures == [("UPDATE_FAILED", "AlreadyExists")], (
        f"the Fanout replacement failed as {failures!r}, expected one UPDATE_FAILED with AlreadyExists"
    )
    taken = _refusal(lambda: kinesis.register_stream_consumer(StreamARN=target_arn, ConsumerName=consumer))
    # The refusal names the consumer and the stream it is taken on, then the owning account,
    # which is graded by its shape only.
    code, message = taken
    head, _, owner = message.removesuffix(".").rpartition(" ")
    assert (code, head) == ("ResourceInUseException",
                            f"Consumer {consumer} under stream {target} already exists for account"), (
        f"registering the taken name directly answered {code!r} with a {len(message)}-char message; "
        f"expected ResourceInUseException naming the consumer and the target stream"
    )
    assert re.fullmatch(r"[0-9]{12}", owner), (
        f"the ResourceInUseException message does not end with a 12-digit account (tail length {len(owner)})"
    )
    assert _fanout_arn(cf, stack_id) == original, "the rolled-back stack points at a different consumer"
    kept = kinesis.describe_stream_consumer(ConsumerARN=original)["ConsumerDescription"]
    assert (kept["StreamARN"] == source_arn, kept["ConsumerStatus"]) == (True, "ACTIVE"), (
        f"after the rollback the original consumer is {kept['ConsumerStatus']!r}, "
        f"on the source stream: {kept['StreamARN'] == source_arn}"
    )
    on_target = _consumers(kinesis, target_arn)
    assert on_target == [(consumer, squatter)], (
        f"the target stream lists {len(on_target)} consumer(s); only the pre-registered one expected"
    )

    _consumer_gone(kinesis, squatter)
    cf.update_stack(StackName=stack_id, TemplateBody=moved)
    status = _until_done(cf, stack_id, min(600.0, _wait_budget(ctx, 200)))
    assert status == "UPDATE_COMPLETE", f"the same update after freeing the name ended {status!r}"
    replacement = _fanout_arn(cf, stack_id)
    assert _is_consumer_arn(ctx, replacement, target, consumer), (
        "the updated Fanout physical id is not a consumer ARN for the target stream and consumer name"
    )
    assert replacement not in (original, squatter), "the update did not register a new consumer"
    landed = _active_consumer(kinesis, replacement, 120)
    assert landed["StreamARN"] == target_arn, "the moved consumer is not on the target stream"
    # A deregistered consumer can stay listed while it finishes deleting.
    deadline = time.monotonic() + 120
    while True:
        left = _consumers(kinesis, source_arn)
        if not left or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert left == [], f"the source stream still lists {len(left)} consumer(s) after the move"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
