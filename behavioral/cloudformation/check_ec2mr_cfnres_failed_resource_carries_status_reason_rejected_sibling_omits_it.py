"""ec2mr-cfnres-failed-resource-carries-status-reason-rejected-sibling-omits-it."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "ec2mr-cfnres-failed-resource-carries-status-reason-rejected-sibling-omits-it"
GROUP = "negative-classes"
SERVICES = ["cloudformation"]


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A resource its service rejects is CREATE_FAILED with a ResourceStatusReason, while its
    successful sibling in the same response omits the ResourceStatusReason key entirely."""
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-behav-cfnres-fail-")
    # ONE thing is broken: the rejected parameter's Value violates its own AllowedPattern, so SSM
    # refuses PutParameter. Everything else in the template is valid, which is what makes the
    # successful sibling a control INSIDE the same response.
    template = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "GoodParam": {"Type": "AWS::SSM::Parameter",
                          "Properties": {"Type": "String", "Value": "42"}},
            # DependsOn is load-bearing: created in parallel, the failure can cancel the sibling
            # ('Resource creation cancelled'); ordering makes the control's success deterministic.
            "RejectedParam": {"Type": "AWS::SSM::Parameter", "DependsOn": "GoodParam",
                              "Properties": {"Type": "String", "Value": "not-a-number",
                                             "AllowedPattern": "^[0-9]+$"}},
        },
    }
    # OnFailure=DO_NOTHING keeps the failed stack inspectable; a rollback would delete the evidence.
    cfn.create_stack(StackName=stack, TemplateBody=json.dumps(template), OnFailure="DO_NOTHING")
    ctx.on_cleanup(lambda: cfn.delete_stack(StackName=stack))
    status = _await_terminal(cfn, stack)
    assert status == "CREATE_FAILED", (
        f"the stack reached {status!r}; this template must fail, because SSM rejects a value that "
        f"violates its AllowedPattern — a target that accepted it is over-permissive"
    )

    rows = {r["LogicalResourceId"]: r for r in _summaries(cfn, stack)}
    assert set(rows) == {"GoodParam", "RejectedParam"}, (
        f"the failed stack lists {sorted(rows)!r}, expected both resources to appear"
    )

    bad = rows["RejectedParam"]
    assert bad["ResourceStatus"] == "CREATE_FAILED", (
        f"the rejected resource reports {bad['ResourceStatus']!r}, not CREATE_FAILED"
    )
    assert "ResourceStatusReason" in bad, (
        f"the CREATE_FAILED resource carries no ResourceStatusReason: {bad!r} — the reason is the "
        f"only place the owning service's refusal survives into CloudFormation's view"
    )
    assert "PutParameter" in bad["ResourceStatusReason"], (
        f"the reason is {bad['ResourceStatusReason']!r}; real AWS quotes the owning service's failed "
        f"operation, which is what makes the failure diagnosable"
    )

    # POSITIVE CONTROL in the same response: the sibling succeeded and OMITS the key.
    good = rows["GoodParam"]
    assert good["ResourceStatus"] == "CREATE_COMPLETE", (
        f"the valid sibling reports {good['ResourceStatus']!r}, not CREATE_COMPLETE — if it did not "
        f"succeed, the omission below would be meaningless"
    )
    assert "ResourceStatusReason" not in good, (
        f"the successful sibling carries ResourceStatusReason "
        f"{good.get('ResourceStatusReason')!r} — real AWS OMITS the key on a resource with nothing "
        f"to explain, and an emulator answering an empty string there has changed the shape a caller "
        f"tests with `in`"
    )

    # The same asymmetry survives the other two operations, so it is a property of the record.
    described = {r["LogicalResourceId"]: r
                 for r in cfn.describe_stack_resources(StackName=stack)["StackResources"]}
    assert "ResourceStatusReason" in described["RejectedParam"], (
        f"DescribeStackResources dropped the reason: {described['RejectedParam']!r}"
    )
    assert "ResourceStatusReason" not in described["GoodParam"], (
        f"DescribeStackResources added a reason to the successful resource: "
        f"{described['GoodParam'].get('ResourceStatusReason')!r}"
    )
    detail = cfn.describe_stack_resource(
        StackName=stack, LogicalResourceId="GoodParam")["StackResourceDetail"]
    assert "ResourceStatusReason" not in detail, (
        f"the singular call added a reason to the successful resource: "
        f"{detail.get('ResourceStatusReason')!r}"
    )

    # EFFECT ABSENT: the stack itself carries the failure, and its own reason names the resource.
    stack_row = cfn.describe_stacks(StackName=stack)["Stacks"][0]
    assert stack_row["StackStatus"] == "CREATE_FAILED", (
        f"the stack reports {stack_row['StackStatus']!r} while holding a CREATE_FAILED resource"
    )
    assert "RejectedParam" in stack_row.get("StackStatusReason", ""), (
        f"the stack's own StackStatusReason is {stack_row.get('StackStatusReason')!r}; real AWS names "
        f"the resource that failed"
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
