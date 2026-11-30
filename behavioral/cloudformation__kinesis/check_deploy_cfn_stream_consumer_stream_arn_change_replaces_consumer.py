"""deploy-cfn-stream-consumer-stream-arn-change-replaces-consumer."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-stream-consumer-stream-arn-change-replaces-consumer"
GROUP = "deploy"
SERVICES = ["cloudformation", "kinesis"]

_SETTLED = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "UPDATE_COMPLETE", "UPDATE_FAILED", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
})
_CHANGE_SET_DONE = frozenset({"CREATE_COMPLETE", "FAILED", "DELETE_COMPLETE", "DELETE_FAILED"})


def _wait_budget(ctx, reserve_s: float, default_s: float = 900.0) -> float:
    """The time left less ``reserve_s`` for the steps after a wait, but never under half the time left."""
    left = ctx.time_left()
    left = default_s if left is None else left
    return max(left - reserve_s, left / 2)


def _template(first: str, second: str, reader: str, consumer: str) -> str:
    """Two one-shard streams and a consumer registered on the stream named by ``reader``."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "First": {"Type": "AWS::Kinesis::Stream", "Properties": {
                "Name": first, "ShardCount": 1,
                "Tags": [{"Key": "sim2real", "Value": CHECK}]}},
            "Second": {"Type": "AWS::Kinesis::Stream", "Properties": {
                "Name": second, "ShardCount": 1,
                "Tags": [{"Key": "sim2real", "Value": CHECK}]}},
            "Reader": {"Type": "AWS::Kinesis::StreamConsumer", "Properties": {
                "ConsumerName": consumer, "StreamARN": {"Fn::GetAtt": [reader, "Arn"]}}},
        },
    })


def _settle(cf, stack_id: str, budget_s: float) -> str:
    deadline = time.monotonic() + budget_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in _SETTLED:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _remove_stack(cf, stack_id: str) -> None:
    """Delete the stack, waiting out any operation in flight; raise unless DELETE_COMPLETE."""
    status = _settle(cf, stack_id, 600)
    if status == "DELETE_COMPLETE":
        return
    cf.delete_stack(StackName=stack_id)
    final = _settle(cf, stack_id, 600)
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {final!r}")


def _physical_id(cf, stack_id: str, logical: str) -> str:
    return cf.describe_stack_resource(
        StackName=stack_id, LogicalResourceId=logical
    )["StackResourceDetail"]["PhysicalResourceId"]


def _consumer_names(kinesis, stream_arn: str) -> list[str]:
    names: list[str] = []
    for page in kinesis.get_paginator("list_stream_consumers").paginate(StreamARN=stream_arn):
        names.extend(c["ConsumerName"] for c in page["Consumers"])
    return names


def _names_until(kinesis, stream_arn: str, done, budget_s: float) -> list[str]:
    """Poll the stream's consumer names until ``done(names)`` holds or the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        names = _consumer_names(kinesis, stream_arn)
        if done(names) or time.monotonic() > deadline:
            return names
        time.sleep(2)


def _active(kinesis, consumer_arn: str, budget_s: float) -> dict:
    """Poll DescribeStreamConsumer until the consumer is ACTIVE; raise after the budget."""
    deadline = time.monotonic() + budget_s
    while True:
        desc = kinesis.describe_stream_consumer(ConsumerARN=consumer_arn)["ConsumerDescription"]
        if desc["ConsumerStatus"] == "ACTIVE":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"consumer still {desc['ConsumerStatus']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _deregistered(kinesis, consumer_arn: str, budget_s: float) -> tuple[str, str]:
    """Poll DescribeStreamConsumer until it refuses the ARN; return the (code, message)."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            status = kinesis.describe_stream_consumer(
                ConsumerARN=consumer_arn
            )["ConsumerDescription"]["ConsumerStatus"]
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        if time.monotonic() > deadline:
            raise AssertionError(f"replaced consumer still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _is_consumer_arn(ctx, arn: str, stream: str, consumer: str) -> bool:
    """A consumer ARN: its stream and name, then the registration epoch seconds."""
    pattern = (rf"arn:aws:kinesis:{re.escape(ctx.region)}:{ctx.account}:stream/{re.escape(stream)}"
               rf"/consumer/{re.escape(consumer)}:[0-9]+")
    return re.fullmatch(pattern, arn) is not None


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Changing a stack's AWS::Kinesis::StreamConsumer StreamARN is planned and executed as a
    replacement: a new consumer of the same name on the new stream, the old one deregistered.
    """
    cf = ctx.client("cloudformation")
    kinesis = ctx.client("kinesis")
    first = ctx.unique_name("sim2real-cnsa-")
    second = ctx.unique_name("sim2real-cnsb-")
    consumer = ctx.unique_name("sim2real-cns-")
    stack = ctx.unique_name("sim2real-cns-stack-")

    stack_id = cf.create_stack(
        StackName=stack, TemplateBody=_template(first, second, "First", consumer),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda: _remove_stack(cf, stack_id))
    status = _settle(cf, stack_id, min(600.0, _wait_budget(ctx, 300)))
    assert status == "CREATE_COMPLETE", f"stack create ended {status!r}"

    first_arn = kinesis.describe_stream_summary(StreamName=first)["StreamDescriptionSummary"]["StreamARN"]
    second_arn = kinesis.describe_stream_summary(StreamName=second)["StreamDescriptionSummary"]["StreamARN"]
    old_arn = _physical_id(cf, stack_id, "Reader")
    assert _is_consumer_arn(ctx, old_arn, first, consumer), (
        "the deployed Reader physical id is not a consumer ARN for the first stream and consumer name"
    )
    old = _active(kinesis, old_arn, min(120.0, _wait_budget(ctx, 300)))
    assert old["StreamARN"] == first_arn, "deployed consumer is not registered on the first stream"

    change_set = cf.create_change_set(
        StackName=stack_id, ChangeSetName=ctx.unique_name("sim2real-move-"),
        TemplateBody=_template(first, second, "Second", consumer), ChangeSetType="UPDATE",
    )["Id"]
    deadline = time.monotonic() + 180
    while True:
        planned = cf.describe_change_set(ChangeSetName=change_set)
        if planned["Status"] in _CHANGE_SET_DONE:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"change set still {planned['Status']!r} after 180s")
        time.sleep(2)
    assert planned["Status"] == "CREATE_COMPLETE", f"change set ended {planned['Status']!r}"
    changes = {c["ResourceChange"]["LogicalResourceId"]: c["ResourceChange"]
               for c in planned["Changes"]}
    assert sorted(changes) == ["Reader"], f"the plan changes {sorted(changes)!r}, expected only Reader"
    plan = changes["Reader"]
    assert (plan["Action"], plan["Replacement"]) == ("Modify", "True"), (
        f"Reader is planned as {plan['Action']!r} with Replacement {plan['Replacement']!r}"
    )
    targets = {(d["Target"]["Attribute"], d["Target"].get("Name"), d["Target"]["RequiresRecreation"])
               for d in plan["Details"]}
    assert ("Properties", "StreamARN", "Always") in targets, (
        f"the plan does not mark StreamARN as always recreating: {sorted(targets)!r}"
    )

    cf.execute_change_set(ChangeSetName=change_set)
    status = _settle(cf, stack_id, min(600.0, _wait_budget(ctx, 240)))
    assert status == "UPDATE_COMPLETE", f"stack update ended {status!r}"

    new_arn = _physical_id(cf, stack_id, "Reader")
    assert _is_consumer_arn(ctx, new_arn, second, consumer), (
        "the updated Reader physical id is not a consumer ARN for the second stream and consumer name"
    )
    assert new_arn != old_arn, "the consumer's physical id did not change across the StreamARN update"
    new = _active(kinesis, new_arn, min(120.0, _wait_budget(ctx, 240)))
    assert new["StreamARN"] == second_arn, "the replacement consumer is not on the second stream"
    assert new["ConsumerName"] == consumer, f"the replacement is named {new['ConsumerName']!r}"

    code, message = _deregistered(kinesis, old_arn, min(180.0, _wait_budget(ctx, 200)))
    # The refusal names the consumer and its old stream; other wording is not graded.
    assert (code == "ResourceNotFoundException"
            and message.startswith(f"Consumer {consumer} ")
            and message.endswith(" not found.")
            and f" {first}," in message), (
        f"the replaced consumer is described as {code!r} with a {len(message)}-char message; expected "
        f"ResourceNotFoundException naming the consumer and its first stream"
    )
    # A deregistered consumer can stay listed while it finishes deleting.
    left = _names_until(kinesis, first_arn, lambda n: consumer not in n, min(120.0, _wait_budget(ctx, 150)))
    assert consumer not in left, "the first stream still lists a consumer of the replaced name"
    landed = _names_until(kinesis, second_arn, lambda n: n == [consumer], min(120.0, _wait_budget(ctx, 90)))
    assert landed == [consumer], f"the second stream lists {len(landed)} consumer(s), expected one"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
