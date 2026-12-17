"""describe-events-failed-filter-keeps-only-failures."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "describe-events-failed-filter-keeps-only-failures"
GROUP = "stack-events"
SERVICES = ["cloudformation"]

# SNS refuses this name at CreateTopic itself, so the stack fails on an API answer and rolls back.
_REFUSED_TOPIC_NAME = "topic name with spaces!"


def _body(with_bad_topic: bool) -> str:
    resources: dict = {"Marker": {"Type": "AWS::CloudFormation::WaitConditionHandle"}}
    if with_bad_topic:
        resources["Broken"] = {
            "Type": "AWS::SNS::Topic",
            "DependsOn": "Marker",
            "Properties": {"TopicName": _REFUSED_TOPIC_NAME},
        }
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources})


def _remove_stack(cfn, name: str) -> None:
    """Delete by name and wait; a name that no longer resolves counts as deleted."""
    cfn.delete_stack(StackName=name)
    cfn.get_waiter("stack_delete_complete").wait(
        StackName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _settled(cfn, name: str) -> dict:
    """The stack once its status has left every *_IN_PROGRESS state."""
    deadline = time.monotonic() + 300
    while True:
        stack = cfn.describe_stacks(StackName=name)["Stacks"][0]
        if not stack["StackStatus"].endswith("IN_PROGRESS"):
            return stack
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {name} still at {stack['StackStatus']!r} after 300 s")
        time.sleep(2)


def _events(cfn, **kwargs) -> list:
    out: list = []
    for page in cfn.get_paginator("describe_events").paginate(**kwargs):
        out.extend(page["OperationEvents"])
    return out


def _until(read, ok, what: str):
    deadline = time.monotonic() + 60
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held; last read: {value!r}")
        time.sleep(2)


def _rows(events: list) -> set:
    return {(e.get("LogicalResourceId"), e.get("ResourceStatus")) for e in events}


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeEvents with FailedEvents=true returns only the failed resource event of a rolled-back
    create, a subset of the unfiltered events; false filters nothing; a healthy stack has none.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/APIReference/API_DescribeEvents.html
    """
    cfn = ctx.client("cloudformation")
    failing = ctx.unique_name("sim2real-evf-fail-")
    healthy = ctx.unique_name("sim2real-evf-ok-")
    for name, bad in ((failing, True), (healthy, False)):
        ctx.on_cleanup(lambda n=name: _remove_stack(cfn, n))
        cfn.create_stack(
            StackName=name, TemplateBody=_body(bad), Tags=[{"Key": "sim2real", "Value": CHECK}]
        )

    failed_stack = _settled(cfn, failing)
    assert failed_stack["StackStatus"] == "ROLLBACK_COMPLETE", (
        f"a create whose topic SNS refuses must roll back; got {failed_stack['StackStatus']!r}"
    )
    ok_stack = _settled(cfn, healthy)
    assert ok_stack["StackStatus"] == "CREATE_COMPLETE", (
        f"a marker-only stack must create; got {ok_stack['StackStatus']!r}"
    )
    create_ops = [
        op["OperationId"] for op in failed_stack.get("LastOperations", [])
        if op.get("OperationType") == "CREATE_STACK"
    ]
    assert len(create_ops) == 1, (
        f"the rolled-back stack must report one CREATE_STACK operation; got "
        f"{failed_stack.get('LastOperations')!r}"
    )

    everything = _until(
        lambda: _events(cfn, StackName=failing),
        lambda evs: (failing, "ROLLBACK_COMPLETE") in _rows(evs),
        f"the unfiltered events of {failing} reaching its ROLLBACK_COMPLETE",
    )
    assert ("Marker", "CREATE_COMPLETE") in _rows(everything), (
        f"the unfiltered events must hold the marker's successful create; got "
        f"{sorted(map(str, _rows(everything)))!r}"
    )

    only_failed = _events(cfn, StackName=failing, Filters={"FailedEvents": True})
    shape = [(e.get("LogicalResourceId"), e.get("ResourceType"), e.get("ResourceStatus"),
              e.get("EventType")) for e in only_failed]
    assert shape == [("Broken", "AWS::SNS::Topic", "CREATE_FAILED", "PROVISIONING_ERROR")], (
        f"FailedEvents=true must return exactly the refused topic's CREATE_FAILED event; got {shape!r}"
    )
    assert only_failed[0]["OperationId"] == create_ops[0], (
        "the failed event must belong to the stack's CREATE_STACK operation"
    )
    all_ids = {e["EventId"] for e in everything}
    assert {e["EventId"] for e in only_failed} <= all_ids, (
        "every filtered event must also appear, under the same EventId, in the unfiltered events"
    )

    not_filtered = _events(cfn, StackName=failing, Filters={"FailedEvents": False})
    assert {e["EventId"] for e in not_filtered} == all_ids, (
        f"FailedEvents=false must return the same {len(all_ids)} events as no filter; got "
        f"{len(not_filtered)}"
    )

    ok_events = _events(cfn, StackName=healthy)
    assert ("Marker", "CREATE_COMPLETE") in _rows(ok_events), (
        f"the healthy stack's events must hold its marker's create; got "
        f"{sorted(map(str, _rows(ok_events)))!r}"
    )
    ok_failed = _events(cfn, StackName=healthy, Filters={"FailedEvents": True})
    assert ok_failed == [], (
        f"a stack that created cleanly has no failed events; FailedEvents=true returned "
        f"{_rows(ok_failed)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
