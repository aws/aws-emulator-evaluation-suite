"""ec2mr-cfnres-in-progress-stack-omits-unstarted-resource."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "ec2mr-cfnres-in-progress-stack-omits-unstarted-resource"
GROUP = "state-machine"
SERVICES = ["cloudformation"]

#: A WaitCondition holds the stack in CREATE_IN_PROGRESS for its whole Timeout, which is what makes
#: the mid-create window observable without a race.
_WAIT_TIMEOUT_S = 360


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Mid-create, a resource CloudFormation has not started is absent from the list, while one in
    flight is CREATE_IN_PROGRESS with reason "Resource creation Initiated"."""
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-behav-cfnres-prog-")
    template = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Handle": {"Type": "AWS::CloudFormation::WaitConditionHandle"},
            # Never signalled, so it blocks for its Timeout and holds the stack mid-create.
            "Wait": {"Type": "AWS::CloudFormation::WaitCondition",
                     "Properties": {"Handle": {"Ref": "Handle"},
                                    "Timeout": str(_WAIT_TIMEOUT_S), "Count": 1}},
            "Blocked": {"Type": "AWS::SSM::Parameter", "DependsOn": "Wait",
                        "Properties": {"Type": "String", "Value": "never-started"}},
        },
    }
    declared = sorted(template["Resources"])
    cfn.create_stack(StackName=stack, TemplateBody=json.dumps(template), OnFailure="DO_NOTHING")
    ctx.on_cleanup(lambda: cfn.delete_stack(StackName=stack))

    # Poll until the blocking resource is IN_PROGRESS — the window, entered by an observable
    # condition rather than a sleep sized to hope.
    rows = _poll_until(
        lambda: {s["LogicalResourceId"]: s for s in _summaries(cfn, stack)},
        lambda got: got.get("Wait", {}).get("ResourceStatus") == "CREATE_IN_PROGRESS",
        timeout_s=180.0,
        description="the WaitCondition is CREATE_IN_PROGRESS",
    )
    assert cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"] \
        == "CREATE_IN_PROGRESS", "the stack must still be mid-create for this window to mean anything"

    assert "Blocked" not in rows, (
        f"the stack lists {sorted(rows)!r} while its dependency is still in flight; real AWS OMITS a "
        f"resource it has not started, and an emulator that pre-creates every row reports a count "
        f"the stack does not yet have"
    )
    assert sorted(rows) == ["Handle", "Wait"], (
        f"mid-create the stack lists {sorted(rows)!r}, expected exactly the two resources that have "
        f"started, out of the {len(declared)} declared ({declared!r})"
    )
    assert len(rows) < len(declared), (
        f"mid-create the stack listed {len(rows)} resources and the template declares "
        f"{len(declared)} — the list must be a strict subset while the create is unfinished"
    )

    wait_row = rows["Wait"]
    assert wait_row["ResourceStatus"] == "CREATE_IN_PROGRESS", (
        f"the blocking resource reports {wait_row['ResourceStatus']!r}"
    )
    assert wait_row.get("ResourceStatusReason") == "Resource creation Initiated", (
        f"the in-flight resource's ResourceStatusReason is "
        f"{wait_row.get('ResourceStatusReason')!r}; real AWS reports 'Resource creation Initiated', "
        f"so the field is NOT failure-only"
    )
    # POSITIVE CONTROL inside the same window: the resource that already finished looks settled and
    # carries no reason, so the two statuses are genuinely distinguished.
    assert rows["Handle"]["ResourceStatus"] == "CREATE_COMPLETE", (
        f"the already-created handle reports {rows['Handle']['ResourceStatus']!r}"
    )
    assert "ResourceStatusReason" not in rows["Handle"], (
        f"the settled resource carries ResourceStatusReason "
        f"{rows['Handle'].get('ResourceStatusReason')!r}"
    )

    # The unstarted resource is unreachable by name as well as absent from the list.
    code, message = _error(
        lambda: cfn.describe_stack_resource(StackName=stack, LogicalResourceId="Blocked"))
    assert code == "ValidationError", (
        f"the singular read of the unstarted 'Blocked' raised {code!r}; real AWS raises "
        f"ValidationError for a resource that does not exist for the stack YET"
    )
    assert message == f"Resource Blocked does not exist for stack {stack}", (
        f"the singular read of the unstarted 'Blocked' answered {message!r}"
    )
    # ...while the template it will be created from already declares it: the two views legitimately
    # disagree mid-create, and that disagreement is the finding.
    summary = cfn.get_template_summary(StackName=stack)
    indexed = sorted(lid for e in summary["ResourceIdentifierSummaries"]
                     for lid in e["LogicalResourceIds"])
    assert "Blocked" in indexed, (
        f"GetTemplateSummary indexes {indexed!r} and does not mention the declared-but-unstarted "
        f"'Blocked'; the TEMPLATE view holds every declared resource even while the RESOURCE view "
        f"does not"
    )


def _summaries(cfn, stack: str) -> list[dict]:
    out: list[dict] = []
    for page in cfn.get_paginator("list_stack_resources").paginate(StackName=stack):
        out.extend(page["StackResourceSummaries"])
    return out


def _error(fn) -> tuple[str, str]:
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call SUCCEEDED and returned {result!r}; real AWS rejects it")


def _poll_until(probe, predicate, *, timeout_s=180.0, interval_s=3.0, description="condition"):
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        try:
            last = probe()
        except ClientError as exc:
            if "does not exist" not in str(exc):
                raise
            last = {}
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
