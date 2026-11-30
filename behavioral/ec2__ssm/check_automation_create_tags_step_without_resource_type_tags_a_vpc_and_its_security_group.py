"""automation-create-tags-step-without-resource-type-tags-a-vpc-and-its-security-group."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "automation-create-tags-step-without-resource-type-tags-a-vpc-and-its-security-group"
GROUP = "automation"
SERVICES = ["ec2", "ssm"]

_FINAL = {"Success", "Failed", "TimedOut", "Cancelled", "CompletedWithSuccess", "CompletedWithFailure"}


def _wait_budget(ctx, reserve_s: float, default_s: float = 900.0) -> float:
    """The time left less ``reserve_s`` for the steps after a wait, but never under half the time left."""
    left = ctx.time_left()
    left = default_s if left is None else left
    return max(left - reserve_s, left / 2)


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _runbook() -> str:
    """One aws:createTags step with no ResourceType, so the EC2 default applies."""
    return json.dumps({
        "schemaVersion": "0.3",
        "parameters": {
            "VpcId": {"type": "String"},
            "GroupId": {"type": "String"},
            "Owner": {"type": "String"},
        },
        "mainSteps": [{
            "name": "labelNetwork",
            "action": "aws:createTags",
            "onFailure": "Abort",
            "inputs": {
                "ResourceIds": ["{{ VpcId }}", "{{ GroupId }}"],
                "Tags": [{"Key": "owner-team", "Value": "{{ Owner }}"},
                         {"Key": "reviewed", "Value": ""}],
            },
        }],
    })


def _wait_final(ssm, execution_id: str, budget_s: float) -> dict:
    """The execution once it reaches a final status; raises if it never does."""
    deadline = time.monotonic() + budget_s
    while True:
        ex = ssm.get_automation_execution(AutomationExecutionId=execution_id)["AutomationExecution"]
        if ex["AutomationExecutionStatus"] in _FINAL:
            return ex
        if time.monotonic() > deadline:
            raise AssertionError(
                f"automation still {ex['AutomationExecutionStatus']!r} after {budget_s:.0f}s"
            )
        time.sleep(2)


def _stop_if_running(ssm, execution_id: str) -> None:
    status = ssm.get_automation_execution(
        AutomationExecutionId=execution_id)["AutomationExecution"]["AutomationExecutionStatus"]
    if status not in _FINAL:
        ssm.stop_automation_execution(AutomationExecutionId=execution_id, Type="Cancel")
        _wait_final(ssm, execution_id, 120)


def _tags_on(ec2, resource_id: str) -> dict:
    pages = ec2.get_paginator("describe_tags").paginate(
        Filters=[{"Name": "resource-id", "Values": [resource_id]}])
    return {t["Key"]: t["Value"] for p in pages for t in p["Tags"]}


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """An aws:createTags step with no ResourceType treats its ids as EC2 resources: one step
    tags both a VPC and a security group, the empty tag value included, as EC2 reads them back.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/automation-action-createtag.html
    """
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    label = ctx.unique_name("sim2real-xsvc-ctag-")
    owner = f"team-{label[-8:]}"

    vpc_id = ec2.create_vpc(
        CidrBlock="10.71.0.0/24",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": [
            {"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": label}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))

    group_id = ec2.create_security_group(
        GroupName=label, Description="sim2real automation tag target", VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": [
            {"Key": "sim2real", "Value": CHECK}]}],
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=group_id),
                             "InvalidGroup.NotFound"))

    ssm.create_document(Name=label, DocumentType="Automation", DocumentFormat="JSON",
                        Content=_runbook(), Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=label), "InvalidDocument"))

    for rid in (vpc_id, group_id):
        before = _tags_on(ec2, rid)
        assert "owner-team" not in before and "reviewed" not in before, (
            f"resource carried the runbook's tags before it ran: {before!r}")

    execution_id = ssm.start_automation_execution(
        DocumentName=label,
        Parameters={"VpcId": [vpc_id], "GroupId": [group_id], "Owner": [owner]},
    )["AutomationExecutionId"]
    ctx.on_cleanup(lambda: _stop_if_running(ssm, execution_id))

    ex = _wait_final(ssm, execution_id, min(240.0, _wait_budget(ctx, 60)))
    assert ex["AutomationExecutionStatus"] == "Success", (
        f"automation ended {ex['AutomationExecutionStatus']!r}, expected 'Success': "
        f"{ex.get('FailureMessage')!r}")
    steps = ex["StepExecutions"]
    assert [(s["Action"], s["StepStatus"]) for s in steps] == [("aws:createTags", "Success")], (
        f"step executions were {[(s['Action'], s['StepStatus']) for s in steps]!r}")

    want = {"owner-team": owner, "reviewed": ""}
    for rid, kind in ((vpc_id, "vpc"), (group_id, "security group")):
        deadline = time.monotonic() + 60
        while True:
            got = _tags_on(ec2, rid)
            if all(got.get(k) == v for k, v in want.items()) or time.monotonic() > deadline:
                break
            time.sleep(2)
        seen = {k: got.get(k) for k in want}
        assert seen == want, f"EC2 reads the {kind}'s runbook tags as {seen!r}, expected {want!r}"
        assert got.get("sim2real") == CHECK, (
            f"the {kind}'s creation tag became {got.get('sim2real')!r}; the step must only add tags")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
