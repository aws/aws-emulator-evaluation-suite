"""ec2mr-cfnres-events-explain-every-listed-resource."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "ec2mr-cfnres-events-explain-every-listed-resource"
GROUP = "state-machine"
SERVICES = ["cloudformation"]


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Every listed resource has a CREATE_IN_PROGRESS -> CREATE_COMPLETE event pair, events are
    newest-first and include the stack itself, and each CREATE_COMPLETE timestamp is within 5 s
    of the resource's LastUpdatedTimestamp, so the resource and event views are one history."""
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-behav-cfnres-ev-")
    template = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Param": {"Type": "AWS::SSM::Parameter",
                      "Properties": {"Type": "String", "Value": "events"}},
            "Queue": {"Type": "AWS::SQS::Queue", "Properties": {}},
        },
    }
    cfn.create_stack(StackName=stack, TemplateBody=json.dumps(template))
    ctx.on_cleanup(lambda: cfn.delete_stack(StackName=stack))
    status = _await_terminal(cfn, stack)
    assert status == "CREATE_COMPLETE", f"stack {stack!r} reached {status!r}, not CREATE_COMPLETE"

    rows = {s["LogicalResourceId"]: s for s in _summaries(cfn, stack)}
    events = _events(cfn, stack)
    # Each resource transitions twice (CREATE_IN_PROGRESS -> CREATE_COMPLETE) and so does the stack
    # itself, so the floor is derived from the resource set rather than asserted as truthiness: a
    # target that returns SOMETHING for describe_stack_events would satisfy `assert events`.
    floor = 2 * (len(rows) + 1)
    assert len(events) >= floor, (
        f"the stack produced {len(events)} events for {len(rows)} resources; every resource and the "
        f"stack itself transition twice, so at least {floor} are owed. Got "
        f"{[(e.get('LogicalResourceId'), e.get('ResourceStatus')) for e in events]!r}"
    )

    # Newest first. Asserted over the whole PAGINATED stream, not one page.
    stamps = [e["Timestamp"] for e in events]
    assert stamps == sorted(stamps, reverse=True), (
        f"the event stream is not newest-first: {stamps!r} — callers read the head to get the latest "
        f"transition, so the order is the contract"
    )

    for lid, row in sorted(rows.items()):
        mine = [e for e in events if e.get("LogicalResourceId") == lid]
        seen = [e["ResourceStatus"] for e in mine]
        assert "CREATE_IN_PROGRESS" in seen and "CREATE_COMPLETE" in seen, (
            f"the events for {lid!r} are {seen!r}; a created resource has both a CREATE_IN_PROGRESS "
            f"and a CREATE_COMPLETE event"
        )
        complete = next(e for e in mine if e["ResourceStatus"] == "CREATE_COMPLETE")
        # AWS documents no exact equality between the two stamps; within 5 s is one transition.
        assert complete["Timestamp"] == row["LastUpdatedTimestamp"] or abs(
            (complete["Timestamp"] - row["LastUpdatedTimestamp"]).total_seconds()
        ) <= 5, (
            f"{lid!r}'s CREATE_COMPLETE event is at {complete['Timestamp']!r} and the resource list "
            f"reports LastUpdatedTimestamp {row['LastUpdatedTimestamp']!r} — one transition, so "
            f"within 5 s"
        )
        assert complete["PhysicalResourceId"] == row["PhysicalResourceId"], (
            f"{lid!r}'s event names physical id {complete['PhysicalResourceId']!r} and the resource "
            f"list {row['PhysicalResourceId']!r}"
        )
        assert complete["ResourceType"] == row["ResourceType"], (
            f"{lid!r}'s event type {complete['ResourceType']!r} != {row['ResourceType']!r}"
        )
        assert complete["StackName"] == stack, (
            f"{lid!r}'s event names stack {complete['StackName']!r}"
        )

    # The stack is its own event subject, with the logical id being the stack NAME — an event
    # CloudFormation emits for a resource that never appears in the resource list.
    stack_events = [e for e in events
                    if e["ResourceType"] == "AWS::CloudFormation::Stack"]
    assert {e["ResourceStatus"] for e in stack_events} == {"CREATE_IN_PROGRESS", "CREATE_COMPLETE"}, (
        f"the stack's own events report {sorted({e['ResourceStatus'] for e in stack_events})!r}"
    )
    assert {e["LogicalResourceId"] for e in stack_events} == {stack}, (
        f"the stack's own events use logical id "
        f"{sorted({e['LogicalResourceId'] for e in stack_events})!r}; real AWS uses the stack NAME"
    )
    assert "AWS::CloudFormation::Stack" not in {r["ResourceType"] for r in rows.values()}, (
        f"the resource list contains an AWS::CloudFormation::Stack row for the stack itself "
        f"({sorted(r['ResourceType'] for r in rows.values())!r}) — a stack is not one of its own "
        f"resources, however it appears in its events"
    )
    # Every event id is unique, which is what lets a caller de-duplicate across pages.
    ids = [e["EventId"] for e in events]
    assert len(ids) == len(set(ids)), (
        f"the stream repeats an EventId across {len(ids)} events; ids must be unique"
    )


def _summaries(cfn, stack: str) -> list[dict]:
    out: list[dict] = []
    for page in cfn.get_paginator("list_stack_resources").paginate(StackName=stack):
        out.extend(page["StackResourceSummaries"])
    return out


def _events(cfn, stack: str) -> list[dict]:
    """Read every page; an event stream is unbounded, so page one is never the whole history."""
    out: list[dict] = []
    for page in cfn.get_paginator("describe_stack_events").paginate(StackName=stack):
        out.extend(page["StackEvents"])
    return out


def _await_terminal(cfn, stack: str, timeout_s: float = 240.0) -> str:
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        try:
            last = cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
        except ClientError as exc:
            if "does not exist" in str(exc):
                return "GONE"
            raise
        if "IN_PROGRESS" not in last:
            return last
        time.sleep(3.0)
    raise AssertionError(f"stack {stack!r} never reached a terminal state within {timeout_s}s; "
                         f"last status was {last!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
