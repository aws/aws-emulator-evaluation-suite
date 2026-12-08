"""deploy-cfn-stream-consumer-tag-change-replaces-and-named-consumer-rolls-back."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-stream-consumer-tag-change-replaces-and-named-consumer-rolls-back"
GROUP = "deploy"
SERVICES = ["cloudformation", "kinesis"]

_TERMINAL = {
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED",
    "UPDATE_FAILED", "DELETE_COMPLETE", "DELETE_FAILED",
}


def _left(ctx, default: float) -> float:
    left = ctx.time_left()
    return default if left is None else min(default, max(left - 90.0, 10.0))


def _template(stream: str, consumer: str, tier: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Source": {"Type": "AWS::Kinesis::Stream",
                       "Properties": {"Name": stream, "ShardCount": 1}},
            "Fanout": {"Type": "AWS::Kinesis::StreamConsumer",
                       "Properties": {"StreamARN": {"Fn::GetAtt": ["Source", "Arn"]},
                                      "ConsumerName": consumer,
                                      "Tags": [{"Key": "tier", "Value": tier}]}},
        },
        "Outputs": {"FanoutArn": {"Value": {"Fn::GetAtt": ["Fanout", "ConsumerARN"]}}},
    })


def _settle(cfn, stack_id: str, budget_s: float) -> str:
    """Poll the stack until it reaches a terminal status and return it."""
    deadline = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in _TERMINAL:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _remove_stack(cfn, stack_id: str) -> None:
    try:
        cfn.delete_stack(StackName=stack_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ValidationError":
            return
        raise
    status = _settle(cfn, stack_id, 600.0)
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack teardown ended {status!r}")


def _output(cfn, stack_id: str) -> str:
    outs = cfn.describe_stacks(StackName=stack_id)["Stacks"][0].get("Outputs", [])
    found = [o["OutputValue"] for o in outs if o["OutputKey"] == "FanoutArn"]
    assert len(found) == 1, f"the stack exposes {len(found)} FanoutArn outputs"
    return found[0]


def _consumer(kinesis, arn: str) -> tuple[str, str, list]:
    """Name, status and the template's own tier tag values of the consumer."""
    d = kinesis.describe_stream_consumer(ConsumerARN=arn)["ConsumerDescription"]
    listed = kinesis.list_tags_for_resource(ResourceARN=arn)["Tags"]
    return d["ConsumerName"], d["ConsumerStatus"], [t.get("Value") for t in listed if t["Key"] == "tier"]


def _await_active(kinesis, arn: str, budget_s: float) -> tuple[str, str, list]:
    deadline = time.monotonic() + budget_s
    while True:
        got = _consumer(kinesis, arn)
        if got[1] == "ACTIVE":
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"consumer still {got[1]!r} after {budget_s:.0f}s")
        time.sleep(2)


def _names_on(kinesis, stream_arn: str) -> list[str]:
    names: list[str] = []
    kwargs: dict = {"StreamARN": stream_arn}
    while True:
        page = kinesis.list_stream_consumers(**kwargs)
        names.extend(c["ConsumerName"] for c in page["Consumers"])
        if not page.get("NextToken"):
            return sorted(names)
        kwargs = {"StreamARN": stream_arn, "NextToken": page["NextToken"]}


def _failed_reasons(cfn, stack_id: str, logical_id: str) -> list[str]:
    """Reasons of every UPDATE_FAILED event the stack recorded for one resource."""
    reasons: list[str] = []
    for page in cfn.get_paginator("describe_stack_events").paginate(StackName=stack_id):
        reasons.extend(e.get("ResourceStatusReason", "") for e in page["StackEvents"]
                       if e["LogicalResourceId"] == logical_id
                       and e["ResourceStatus"] == "UPDATE_FAILED")
    return reasons


def _plan(cfn, stack_id: str, body: str, label: str, budget_s: float) -> list:
    cs = cfn.create_change_set(StackName=stack_id, ChangeSetName=label, TemplateBody=body,
                               ChangeSetType="UPDATE")["Id"]
    deadline = time.monotonic() + budget_s
    while True:
        d = cfn.describe_change_set(ChangeSetName=cs)
        if d["Status"] in ("CREATE_COMPLETE", "FAILED"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"change set still {d['Status']!r} after {budget_s:.0f}s")
        time.sleep(2)
    assert d["Status"] == "CREATE_COMPLETE", f"the change set ended {d['Status']!r}"
    plan = sorted(
        (c["ResourceChange"]["LogicalResourceId"], c["ResourceChange"]["Action"],
         c["ResourceChange"].get("Replacement"),
         sorted((x["Target"]["Attribute"], x["Target"].get("Name"),
                 x["Target"].get("RequiresRecreation")) for x in c["ResourceChange"]["Details"]))
        for c in d["Changes"]
    )
    return [cs, plan]


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Tags of a CloudFormation StreamConsumer are create-only: a tag change is planned as a
    replacement, which a fixed ConsumerName cannot complete, so the update rolls back to the
    original consumer; with a new name the replacement carries the new tag and drops the old one.
    """
    cfn = ctx.client("cloudformation")
    kinesis = ctx.client("kinesis")
    stream = ctx.unique_name("sim2real-xsvc-cstag-")
    first, second = ctx.unique_name("sim2real-xsvc-r1-"), ctx.unique_name("sim2real-xsvc-r2-")

    stack_id = cfn.create_stack(StackName=ctx.unique_name("sim2real-xsvc-cstag-"),
                                TemplateBody=_template(stream, first, "blue"),
                                Tags=[{"Key": "sim2real", "Value": CHECK}])["StackId"]
    ctx.on_cleanup(lambda: _remove_stack(cfn, stack_id))
    status = _settle(cfn, stack_id, _left(ctx, 300.0))
    assert status == "CREATE_COMPLETE", f"the consumer stack ended {status!r}"

    old_arn = _output(cfn, stack_id)
    consumer_re = rf"arn:aws[a-z-]*:kinesis:{re.escape(ctx.region)}:{ctx.account}:stream/" \
                  rf"{re.escape(stream)}/consumer/{re.escape(first)}:\d+"
    assert re.fullmatch(consumer_re, old_arn), f"the consumer ARN has the wrong shape: {old_arn!r}"
    assert _await_active(kinesis, old_arn, _left(ctx, 120.0)) == (first, "ACTIVE", ["blue"]), (
        f"the deployed consumer read {_consumer(kinesis, old_arn)!r}"
    )
    stream_arn = kinesis.describe_stream_summary(StreamName=stream)[
        "StreamDescriptionSummary"]["StreamARN"]

    # Only the tag changes: the plan replaces the consumer.
    cs, plan = _plan(cfn, stack_id, _template(stream, first, "green"), "retag", _left(ctx, 120.0))
    assert plan == [("Fanout", "Modify", "True", [("Properties", "Tags", "Always")])], (
        f"a tag-only change set planned {plan!r}"
    )
    cfn.execute_change_set(ChangeSetName=cs)
    status = _settle(cfn, stack_id, _left(ctx, 300.0))
    assert status == "UPDATE_ROLLBACK_COMPLETE", f"the tag-only update ended {status!r}"
    reasons = _failed_reasons(cfn, stack_id, "Fanout")
    assert len(reasons) == 1, f"the consumer resource recorded {len(reasons)} UPDATE_FAILED events"
    # Only two tokens of the free-text reason are graded: the handler code and the duplicate name.
    duplicate = f"Consumer {first} under stream {stream} already exists for account {ctx.account}."
    assert (duplicate in reasons[0], "HandlerErrorCode: AlreadyExists" in reasons[0]) == (True, True), (
        "the consumer's UPDATE_FAILED reason lacks the duplicate-ConsumerName refusal or the "
        "AlreadyExists handler error code"
    )
    assert _output(cfn, stack_id) == old_arn, "the rolled-back stack points at another consumer"
    assert _consumer(kinesis, old_arn) == (first, "ACTIVE", ["blue"]), (
        f"after the rollback the original consumer read {_consumer(kinesis, old_arn)!r}"
    )
    assert _names_on(kinesis, stream_arn) == [first], (
        f"after the rollback the stream lists consumers {_names_on(kinesis, stream_arn)!r}"
    )

    # The legal neighbour: a new name lets the replacement complete with the new tag.
    cs, plan = _plan(cfn, stack_id, _template(stream, second, "green"), "rename-retag",
                     _left(ctx, 120.0))
    assert plan == [("Fanout", "Modify", "True", [("Properties", "ConsumerName", "Always"),
                                                  ("Properties", "Tags", "Always")])], (
        f"a rename-and-retag change set planned {plan!r}"
    )
    cfn.execute_change_set(ChangeSetName=cs)
    status = _settle(cfn, stack_id, _left(ctx, 300.0))
    assert status == "UPDATE_COMPLETE", f"the rename-and-retag update ended {status!r}"
    new_arn = _output(cfn, stack_id)
    assert new_arn != old_arn, "the replacement kept the original consumer ARN"
    assert _await_active(kinesis, new_arn, _left(ctx, 120.0)) == (second, "ACTIVE", ["green"]), (
        f"the replacement consumer read {_consumer(kinesis, new_arn)!r}"
    )

    created_at = old_arn.rsplit(":", 1)[1]
    deadline = time.monotonic() + _left(ctx, 120.0)
    while True:
        try:
            kinesis.describe_stream_consumer(ConsumerARN=old_arn)
        except ClientError as exc:
            got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
            break
        assert time.monotonic() < deadline, "the replaced consumer was never deregistered"
        time.sleep(2)
    assert got == ("ResourceNotFoundException",
                   f"Consumer {first} with creation timestamp {created_at} under stream: "
                   f"{stream}, account {ctx.account} not found."), (
        f"describing the replaced consumer answered {got!r}"
    )
    deadline = time.monotonic() + _left(ctx, 60.0)
    while (names := _names_on(kinesis, stream_arn)) != [second]:
        assert time.monotonic() < deadline, f"after the replacement the stream lists {names!r}"
        time.sleep(2)

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
