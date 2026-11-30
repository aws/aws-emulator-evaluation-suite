"""ec2mr-cfnres-list-summaries-key-set-and-count."""
from __future__ import annotations

import json
import time
import urllib.parse

from behavioral_harness import tags

CHECK = "ec2mr-cfnres-list-summaries-key-set-and-count"
GROUP = "state-machine"
SERVICES = ["cloudformation"]

#: Exactly what a StackResourceSummary carries on real AWS. The absent keys are ones the sibling
#: DescribeStackResources elements carry, which a summary must not.
_SUMMARY_KEYS = {"LogicalResourceId", "PhysicalResourceId", "ResourceType",
                 "LastUpdatedTimestamp", "ResourceStatus", "DriftInformation"}
_SUMMARY_ABSENT = ("StackId", "StackName", "Metadata", "Timestamp", "ResourceStatusReason")


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListStackResources returns one summary per declared resource with exactly the summary key set
    (no StackId, StackName, Metadata, Timestamp or ResourceStatusReason) and the right types/ids."""
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-behav-cfnres-keys-")
    template = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Param": {"Type": "AWS::SSM::Parameter",
                      "Properties": {"Type": "String", "Value": "keyset"}},
            "Queue": {"Type": "AWS::SQS::Queue", "Properties": {}},
            "Topic": {"Type": "AWS::SNS::Topic", "Properties": {}},
        },
    }
    want_types = {"Param": "AWS::SSM::Parameter", "Queue": "AWS::SQS::Queue",
                  "Topic": "AWS::SNS::Topic"}
    cfn.create_stack(StackName=stack, TemplateBody=json.dumps(template))
    ctx.on_cleanup(lambda: cfn.delete_stack(StackName=stack))
    status = _await_terminal(cfn, stack)
    assert status == "CREATE_COMPLETE", f"stack {stack!r} reached {status!r}, not CREATE_COMPLETE"

    summaries = _summaries(cfn, stack)

    # Three declared resources, three summaries, and no invented fourth row.
    assert len(summaries) == len(want_types), (
        f"the stack declares {len(want_types)} resources and ListStackResources returned "
        f"{len(summaries)}: {[s.get('LogicalResourceId') for s in summaries]!r}"
    )
    got_types = {s["LogicalResourceId"]: s["ResourceType"] for s in summaries}
    assert got_types == want_types, (
        f"ResourceType per logical id is {got_types!r}, the template declares {want_types!r}"
    )

    # Projecting PhysicalResourceId by ResourceType must yield exactly one queue.
    queue_ids = [s["PhysicalResourceId"] for s in summaries
                 if s["ResourceType"] == "AWS::SQS::Queue"]
    assert len(queue_ids) == 1, f"expected exactly one AWS::SQS::Queue row, got {queue_ids!r}"
    queue_url = urllib.parse.urlsplit(queue_ids[0])
    assert queue_url.scheme in ("http", "https") and queue_url.hostname, (
        f"the queue's PhysicalResourceId is {queue_ids[0]!r}; real AWS reports an http(s) SQS "
        f"queue URL with a host"
    )

    for s in summaries:
        lid = s["LogicalResourceId"]
        assert set(s) == _SUMMARY_KEYS, (
            f"summary for {lid!r} carries keys {sorted(s)!r}, real AWS sends exactly "
            f"{sorted(_SUMMARY_KEYS)!r}"
        )
        for absent in _SUMMARY_ABSENT:
            assert absent not in s, (
                f"summary for {lid!r} carries {absent!r}={s.get(absent)!r} — real AWS OMITS that "
                f"key from a StackResourceSummary, and an omission filled in is changed behaviour "
                f"wearing a correct-looking response"
            )
        assert s["ResourceStatus"] == "CREATE_COMPLETE", (
            f"{lid!r} is {s['ResourceStatus']!r} in a CREATE_COMPLETE stack"
        )
        assert s["DriftInformation"] == {"StackResourceDriftStatus": "NOT_CHECKED"}, (
            f"{lid!r} reports DriftInformation {s['DriftInformation']!r}; an undrifted, unchecked "
            f"resource is NOT_CHECKED and carries no other key"
        )


def _summaries(cfn, stack: str) -> list[dict]:
    """All summaries across every page, sorted by logical id."""
    out: list[dict] = []
    for page in cfn.get_paginator("list_stack_resources").paginate(StackName=stack):
        out.extend(page["StackResourceSummaries"])
    return sorted(out, key=lambda s: s["LogicalResourceId"])


def _await_terminal(cfn, stack: str, timeout_s: float = 240.0) -> str:
    """Poll for ANY terminal state, then let the caller assert on success: waiting only for
    CREATE_COMPLETE spends the whole budget hiding the CREATE_FAILED that explains the failure."""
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
