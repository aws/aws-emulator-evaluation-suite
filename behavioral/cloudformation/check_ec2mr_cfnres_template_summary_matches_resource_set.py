"""ec2mr-cfnres-template-summary-matches-resource-set."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "ec2mr-cfnres-template-summary-matches-resource-set"
GROUP = "state-machine"
SERVICES = ["cloudformation"]


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The stored template, GetTemplateSummary and the live resource list agree on logical ids,
    types and count; ResourceTypes has one entry per resource and is not deduplicated.
    """
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-behav-cfnres-sum-")
    declared = {
        "Param": "AWS::SSM::Parameter",
        "Queue": "AWS::SQS::Queue",
        "Topic": "AWS::SNS::Topic",
        "Second": "AWS::SSM::Parameter",
    }
    template = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Param": {"Type": "AWS::SSM::Parameter",
                      "Properties": {"Type": "String", "Value": "one"}},
            "Second": {"Type": "AWS::SSM::Parameter",
                       "Properties": {"Type": "String", "Value": "two"}},
            "Queue": {"Type": "AWS::SQS::Queue", "Properties": {}},
            "Topic": {"Type": "AWS::SNS::Topic", "Properties": {}},
        },
    }
    cfn.create_stack(StackName=stack, TemplateBody=json.dumps(template))
    ctx.on_cleanup(lambda: cfn.delete_stack(StackName=stack))
    status = _await_terminal(cfn, stack)
    assert status == "CREATE_COMPLETE", f"stack {stack!r} reached {status!r}, not CREATE_COMPLETE"

    live = {s["LogicalResourceId"]: s["ResourceType"] for s in _summaries(cfn, stack)}
    assert live == declared, (
        f"the live resource list is {live!r}, the template declares {declared!r}"
    )

    stored = cfn.get_template(StackName=stack)["TemplateBody"]
    if isinstance(stored, str):
        stored = json.loads(stored)
    assert set(stored["Resources"]) == set(declared), (
        f"the stored template declares {sorted(stored['Resources'])!r}, the stack holds "
        f"{sorted(declared)!r}"
    )
    stored_types = {k: v["Type"] for k, v in stored["Resources"].items()}
    assert stored_types == declared, (
        f"the stored template's types are {stored_types!r} — expected {declared!r}"
    )

    summary = cfn.get_template_summary(StackName=stack)
    # ResourceTypes has one entry per resource and is not deduplicated (two SSM parameters give two
    # identical entries); its order is not documented, so compare sorted.
    assert sorted(summary["ResourceTypes"]) == sorted(declared.values()), (
        f"GetTemplateSummary reports ResourceTypes {sorted(summary['ResourceTypes'])!r}; real AWS "
        f"reports one entry per resource, i.e. {sorted(declared.values())!r}"
    )
    assert len(summary["ResourceTypes"]) == len(declared), (
        f"ResourceTypes has {len(summary['ResourceTypes'])} entries for {len(declared)} resources — "
        f"the list is NOT deduplicated on real AWS, however much its name suggests it should be"
    )
    # ResourceIdentifierSummaries groups logical ids by type, so the two SSM parameters share one entry.
    grouped = {e["ResourceType"]: sorted(e["LogicalResourceIds"])
               for e in summary["ResourceIdentifierSummaries"]}
    want_grouped = {"AWS::SSM::Parameter": ["Param", "Second"],
                    "AWS::SQS::Queue": ["Queue"],
                    "AWS::SNS::Topic": ["Topic"]}
    assert grouped == want_grouped, (
        f"ResourceIdentifierSummaries groups as {grouped!r}, expected {want_grouped!r}"
    )
    total = sum(len(ids) for ids in grouped.values())
    assert total == len(live), (
        f"the summary indexes {total} logical ids and the live stack holds {len(live)}; the total "
        f"the task's answer reports has to be the same number whichever view produced it"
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
