"""cfn-kms-key-pending-window-out-of-range-rejected-at-create."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "cfn-kms-key-pending-window-out-of-range-rejected-at-create"
GROUP = "deploy"
SERVICES = ["cloudformation", "kms"]

_BUDGET_S = 300.0


def _settle(cfn, stack_id: str) -> dict:
    """The stack once it leaves every *_IN_PROGRESS status, bounded."""
    deadline = time.monotonic() + _BUDGET_S
    while True:
        stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
        if not stack["StackStatus"].endswith("_IN_PROGRESS"):
            return stack
        assert time.monotonic() < deadline, f"stack still {stack['StackStatus']} after {_BUDGET_S}s"
        time.sleep(3)


def _teardown(cfn, kms, stack_id: str) -> None:
    """Delete the stack; a key the stack cannot delete is scheduled directly and retained."""
    cfn.delete_stack(StackName=stack_id)
    stack = _settle(cfn, stack_id)
    if stack["StackStatus"] == "DELETE_FAILED":
        for res in cfn.describe_stack_resources(StackName=stack_id)["StackResources"]:
            if res["ResourceType"] == "AWS::KMS::Key" and res.get("PhysicalResourceId"):
                kms.schedule_key_deletion(KeyId=res["PhysicalResourceId"], PendingWindowInDays=7)
        cfn.delete_stack(StackName=stack_id, RetainResources=["Key"])
        _settle(cfn, stack_id)


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An AWS::KMS::Key whose PendingWindowInDays is outside 7-30 fails to create and the stack
    rolls back, rather than creating a key the stack can later never delete.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-kms-key.html
    """
    cfn = ctx.client("cloudformation")
    kms = ctx.client("kms")
    template = {
        "Resources": {"Key": {"Type": "AWS::KMS::Key", "Properties": {
            "Description": "pending window outside the documented range",
            "PendingWindowInDays": 40,
        }}},
    }
    stack_id = cfn.create_stack(
        StackName=ctx.unique_name("sim2real-behav-cfnkmswin-"), TemplateBody=json.dumps(template)
    )["StackId"]
    ctx.on_cleanup(lambda: _teardown(cfn, kms, stack_id))

    stack = _settle(cfn, stack_id)
    failed = [
        e for e in cfn.describe_stack_events(StackName=stack_id)["StackEvents"]
        if e["LogicalResourceId"] == "Key" and e["ResourceStatus"] == "CREATE_FAILED"
    ]
    assert stack["StackStatus"] == "ROLLBACK_COMPLETE", (
        f"a template with PendingWindowInDays=40 ended {stack['StackStatus']!r}; the property's "
        f"documented range is 7-30, so the key must fail to create and the stack roll back"
    )
    assert failed, "the stack rolled back but the Key resource reported no CREATE_FAILED event"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
