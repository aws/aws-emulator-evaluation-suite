"""ec2mr-cfnres-describe-adds-stack-identity-and-renames-timestamp."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "ec2mr-cfnres-describe-adds-stack-identity-and-renames-timestamp"
GROUP = "state-machine"
SERVICES = ["cloudformation"]

#: DescribeStackResources adds the owning stack's identity to every element and spells the
#: instant `Timestamp`, where the ListStackResources summary spells it `LastUpdatedTimestamp`.
_DESCRIBE_KEYS = {"StackName", "StackId", "LogicalResourceId", "PhysicalResourceId",
                  "ResourceType", "Timestamp", "ResourceStatus", "DriftInformation"}


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Over the same resources, DescribeStackResources adds StackName/StackId, names the instant
    `Timestamp` instead of `LastUpdatedTimestamp`, has no NextToken, and agrees on shared fields."""
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-behav-cfnres-shape-")
    template = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Param": {"Type": "AWS::SSM::Parameter",
                      "Properties": {"Type": "String", "Value": "shape"}},
            "Queue": {"Type": "AWS::SQS::Queue", "Properties": {}},
        },
    }
    cfn.create_stack(StackName=stack, TemplateBody=json.dumps(template))
    ctx.on_cleanup(lambda: cfn.delete_stack(StackName=stack))
    status = _await_terminal(cfn, stack)
    assert status == "CREATE_COMPLETE", f"stack {stack!r} reached {status!r}, not CREATE_COMPLETE"
    stack_id = cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackId"]

    described = cfn.describe_stack_resources(StackName=stack)
    resources = sorted(described["StackResources"], key=lambda r: r["LogicalResourceId"])
    summaries = {s["LogicalResourceId"]: s for s in _summaries(cfn, stack)}

    assert "NextToken" not in described, (
        f"DescribeStackResources returned a NextToken ({described.get('NextToken')!r}); the "
        f"operation does not paginate on real AWS, so a token here is a shape an emulator invented"
    )
    assert len(resources) == len(summaries) == 2, (
        f"describe returned {len(resources)} resources and list returned {len(summaries)}; the "
        f"template declares 2"
    )

    for r in resources:
        lid = r["LogicalResourceId"]
        assert set(r) == _DESCRIBE_KEYS, (
            f"describe element for {lid!r} carries keys {sorted(r)!r}, real AWS sends exactly "
            f"{sorted(_DESCRIBE_KEYS)!r}"
        )
        # The two identity keys the SUMMARY form omits are exactly what the describe form adds.
        assert r["StackName"] == stack, f"{lid!r} reports StackName {r['StackName']!r}, not {stack!r}"
        assert r["StackId"] == stack_id, (
            f"{lid!r} reports StackId {r['StackId']!r}, but describe_stacks says {stack_id!r}"
        )
        assert "Metadata" not in r, (
            f"describe element for {lid!r} carries Metadata {r.get('Metadata')!r} — only the "
            f"singular DescribeStackResource returns Metadata on real AWS"
        )
        assert "LastUpdatedTimestamp" not in r, (
            f"describe element for {lid!r} spells its instant LastUpdatedTimestamp; the describe "
            f"form spells it Timestamp and only the LIST form uses LastUpdatedTimestamp"
        )
        summary = summaries[lid]
        assert r["Timestamp"] == summary["LastUpdatedTimestamp"], (
            f"the two spellings disagree for {lid!r}: describe.Timestamp={r['Timestamp']!r} vs "
            f"list.LastUpdatedTimestamp={summary['LastUpdatedTimestamp']!r} — one instant, two names"
        )
        for shared in ("PhysicalResourceId", "ResourceType", "ResourceStatus", "DriftInformation"):
            assert r[shared] == summary[shared], (
                f"{lid!r}: describe says {shared}={r[shared]!r} and list says {summary[shared]!r}; "
                f"the two operations must agree on every field they share"
            )


def _summaries(cfn, stack: str) -> list[dict]:
    out: list[dict] = []
    for page in cfn.get_paginator("list_stack_resources").paginate(StackName=stack):
        out.extend(page["StackResourceSummaries"])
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
