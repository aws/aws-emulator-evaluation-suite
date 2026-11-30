"""deploy-cfn-kinesis-streamconsumer-rename-replaces-consumer."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-kinesis-streamconsumer-rename-replaces-consumer"
GROUP = "deploy"
SERVICES = ["cloudformation", "kinesis"]


def _template(stream: str, consumer: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Feed": {"Type": "AWS::Kinesis::Stream",
                     "Properties": {"Name": stream, "ShardCount": 1}},
            "Reader": {"Type": "AWS::Kinesis::StreamConsumer",
                       "Properties": {"ConsumerName": consumer,
                                      "StreamARN": {"Fn::GetAtt": ["Feed", "Arn"]}}},
        },
        "Outputs": {
            "FeedArn": {"Value": {"Fn::GetAtt": ["Feed", "Arn"]}},
            "ReaderArn": {"Value": {"Ref": "Reader"}},
        },
    })


def _settled(cfn, stack_id: str, budget_s: float = 600.0) -> str:
    """The first stack status that is neither in progress nor awaiting review."""
    end = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > end:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _remove_stack(cfn, stack_id: str) -> None:
    """Delete the stack by id and wait for DELETE_COMPLETE; anything else raises."""
    if cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"].endswith("_IN_PROGRESS"):
        _settled(cfn, stack_id)
    cfn.delete_stack(StackName=stack_id)
    status = _settled(cfn, stack_id)
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {status!r}")


def _outputs(cfn, stack_id: str) -> dict:
    stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


def _consumer_state(kin, arn: str):
    """``(name, status)`` of the consumer, or ``(code, message)`` once Kinesis no longer has it."""
    try:
        d = kin.describe_stream_consumer(ConsumerARN=arn)["ConsumerDescription"]
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    return d["ConsumerName"], d["ConsumerStatus"]


def _until(read, done, budget_s: float = 180.0):
    """Poll ``read()`` every 2 s until ``done(value)``; the last value is quoted on timeout."""
    end = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"still {value!r} after {budget_s:.0f}s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ConsumerName of a CloudFormation StreamConsumer is create-only: a rename is planned as a
    replacement, and executing it registers a new consumer under the new name with a new ARN
    while Kinesis deregisters the old one, leaving the stream itself in place."""
    cfn = ctx.client("cloudformation")
    kin = ctx.client("kinesis")
    stream = ctx.unique_name("sim2real-ren-feed-")
    first = ctx.unique_name("sim2real-ren-a-")
    second = ctx.unique_name("sim2real-ren-b-")

    stack_id = cfn.create_stack(StackName=ctx.unique_name("sim2real-ren-stack-"),
                                TemplateBody=_template(stream, first),
                                Tags=[{"Key": "sim2real", "Value": CHECK}])["StackId"]
    ctx.on_cleanup(lambda: _remove_stack(cfn, stack_id))
    status = _settled(cfn, stack_id)
    assert status == "CREATE_COMPLETE", f"the consumer stack ended {status!r}"
    before = _outputs(cfn, stack_id)
    old_arn = before["ReaderArn"]
    state = _until(lambda: _consumer_state(kin, old_arn), lambda v: v[1] == "ACTIVE")
    assert state == (first, "ACTIVE"), f"the first consumer read {state!r}"
    born = kin.describe_stream_consumer(ConsumerARN=old_arn)["ConsumerDescription"][
        "ConsumerCreationTimestamp"]
    created = kin.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"][
        "StreamCreationTimestamp"]

    cs_id = cfn.create_change_set(StackName=stack_id, ChangeSetName=ctx.unique_name("sim2real-ren-cs-"),
                                  ChangeSetType="UPDATE", TemplateBody=_template(stream, second))["Id"]
    cs = _until(lambda: cfn.describe_change_set(ChangeSetName=cs_id),
                lambda v: v["Status"] in ("CREATE_COMPLETE", "FAILED"))
    plan = [(c["ResourceChange"]["Action"], c["ResourceChange"]["LogicalResourceId"],
             c["ResourceChange"].get("Replacement"),
             sorted((d["Target"].get("Attribute"), d["Target"].get("Name"),
                     d["Target"].get("RequiresRecreation"))
                    for d in c["ResourceChange"].get("Details", [])))
            for c in cs.get("Changes", [])]
    want = [("Modify", "Reader", "True", [("Properties", "ConsumerName", "Always")])]
    assert (cs["Status"], plan) == ("CREATE_COMPLETE", want), (
        f"the rename change set was {cs['Status']!r} planning {plan!r}, expected {want!r}")

    cfn.execute_change_set(ChangeSetName=cs_id)
    status = _settled(cfn, stack_id)
    assert status == "UPDATE_COMPLETE", f"the rename update ended {status!r}"
    after = _outputs(cfn, stack_id)
    new_arn = after["ReaderArn"]
    assert new_arn != old_arn and after["FeedArn"] == before["FeedArn"], (
        "the rename kept the consumer ARN or moved the stream: "
        f"consumer same={new_arn == old_arn}, stream same={after['FeedArn'] == before['FeedArn']}")
    state = _until(lambda: _consumer_state(kin, new_arn), lambda v: v[1] == "ACTIVE")
    assert state == (second, "ACTIVE"), f"the replacement consumer read {state!r}"

    gone = _until(lambda: _consumer_state(kin, old_arn), lambda v: v[0] != first)
    want_gone = ("ResourceNotFoundException",
                 f"Consumer {first} with creation timestamp {int(born.timestamp())} under stream: "
                 f"{stream}, account {ctx.account} not found.")
    assert gone == want_gone, f"the replaced consumer answered {gone!r}, expected {want_gone!r}"
    names = sorted(c["ConsumerName"]
                   for p in kin.get_paginator("list_stream_consumers").paginate(
                       StreamARN=after["FeedArn"])
                   for c in p["Consumers"])
    stream_now = kin.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"]
    assert (names, stream_now["StreamCreationTimestamp"], stream_now["ConsumerCount"]) == (
        [second], created, 1), (
        f"after the rename the stream lists {names!r}, created-at same="
        f"{stream_now['StreamCreationTimestamp'] == created}, ConsumerCount "
        f"{stream_now['ConsumerCount']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
