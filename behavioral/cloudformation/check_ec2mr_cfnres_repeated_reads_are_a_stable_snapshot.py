"""ec2mr-cfnres-repeated-reads-are-a-stable-snapshot."""
from __future__ import annotations

import json
import time
from concurrent.futures import ThreadPoolExecutor

from behavioral_harness import tags

CHECK = "ec2mr-cfnres-repeated-reads-are-a-stable-snapshot"
GROUP = "state-machine"
SERVICES = ["cloudformation"]


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Repeated, spaced and concurrent reads of a settled stack return the same resources with the
    same LastUpdatedTimestamp (the last transition instant, not the read time)."""
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-behav-cfnres-snap-")
    template = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Param": {"Type": "AWS::SSM::Parameter",
                      "Properties": {"Type": "String", "Value": "snapshot"}},
            "Queue": {"Type": "AWS::SQS::Queue", "Properties": {}},
            "Topic": {"Type": "AWS::SNS::Topic", "Properties": {}},
        },
    }
    cfn.create_stack(StackName=stack, TemplateBody=json.dumps(template))
    ctx.on_cleanup(lambda: cfn.delete_stack(StackName=stack))
    status = _await_terminal(cfn, stack)
    assert status == "CREATE_COMPLETE", f"stack {stack!r} reached {status!r}, not CREATE_COMPLETE"

    first = _snapshot(cfn, stack)
    assert len(first) == 3, f"the settled stack reports {len(first)} resources: {first!r}"
    # Every timestamp predates the read that observed it — a transition instant, not `now`.
    read_at = time.time()
    for lid, (_type, _pid, stamp) in sorted(first.items()):
        assert stamp.timestamp() <= read_at, (
            f"{lid!r} reports LastUpdatedTimestamp {stamp!r}, which is AFTER the read at {read_at}; "
            f"the field is when the resource last transitioned"
        )

    # A settled stack must not move: the gap is what makes a `now` stamp visible. Waited on the clock
    # itself, bounded, until at least 3s of wall time separate the first read from the second.
    gap_until, gap_deadline = read_at + 3.0, time.monotonic() + 30.0
    while time.monotonic() < gap_deadline:
        if time.time() >= gap_until:
            break
        time.sleep(0.5)
    second = _snapshot(cfn, stack)
    assert second == first, (
        f"a second read of a settled stack returned {second!r}, the first returned {first!r} — "
        f"including LastUpdatedTimestamp, which must not advance between reads"
    )

    # Concurrency: four simultaneous readers must see one snapshot, not four partial ones.
    with ThreadPoolExecutor(max_workers=4) as pool:
        concurrent = [f.result() for f in [pool.submit(_snapshot, cfn, stack) for _ in range(4)]]
    for i, snap in enumerate(concurrent):
        assert snap == first, (
            f"concurrent reader {i} saw {snap!r}, the sequential read saw {first!r} — a settled "
            f"stack's resource set is one consistent snapshot under concurrency"
        )

    # The describe form is the same snapshot, so the invariant is not an artefact of one operation.
    described = {r["LogicalResourceId"]: (r["ResourceType"], r["PhysicalResourceId"], r["Timestamp"])
                 for r in cfn.describe_stack_resources(StackName=stack)["StackResources"]}
    assert described == first, (
        f"DescribeStackResources reports {described!r} where ListStackResources reports {first!r}"
    )


def _snapshot(cfn, stack: str) -> dict:
    """All summaries keyed by logical id; summary ORDER is not a documented guarantee."""
    rows: list[dict] = []
    for page in cfn.get_paginator("list_stack_resources").paginate(StackName=stack):
        rows.extend(page["StackResourceSummaries"])
    return {r["LogicalResourceId"]: (r["ResourceType"], r["PhysicalResourceId"],
                                     r["LastUpdatedTimestamp"]) for r in rows}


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
