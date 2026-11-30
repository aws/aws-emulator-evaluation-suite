"""create-tags-runbook-step-with-ec2-dry-run-input-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-tags-runbook-step-with-ec2-dry-run-input-rejected"
GROUP = "automation"
SERVICES = ["ec2", "ssm"]

_FINAL = {"Success", "Failed", "TimedOut", "Cancelled", "CompletedWithSuccess", "CompletedWithFailure"}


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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _step_inputs(with_dry_run: bool) -> dict:
    inputs = {"ResourceIds": ["{{ Target }}"], "Tags": [{"Key": "stage", "Value": "{{ Stage }}"}]}
    if with_dry_run:
        inputs["DryRun"] = True
    return inputs


def _content(with_dry_run: bool) -> str:
    return json.dumps({
        "schemaVersion": "0.3",
        "parameters": {"Target": {"type": "String"}, "Stage": {"type": "String"}},
        "mainSteps": [{"name": "stamp", "action": "aws:createTags", "onFailure": "Abort",
                       "inputs": _step_inputs(with_dry_run)}],
    })


def _budget_s(ctx, cap_s: float, reserve_s: float) -> float:
    """A wait's timeout: ``cap_s``, cut to the time left less ``reserve_s`` but not below half."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - reserve_s, left / 2)))


def _wait_final(ssm, execution_id: str, budget_s: float, cap_s=None) -> dict:
    """The execution once it reaches a final status; raises if it never does."""
    deadline = time.monotonic() + budget_s
    while True:
        ex = ssm.get_automation_execution(AutomationExecutionId=execution_id)["AutomationExecution"]
        if ex["AutomationExecutionStatus"] in _FINAL:
            return ex
        if time.monotonic() > deadline:
            if cap_s is not None and budget_s < cap_s:
                raise TimeoutError(
                    f"automation still {ex['AutomationExecutionStatus']!r}: the run budget ended "
                    "first; not graded"
                )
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


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """aws:createTags accepts only ResourceIds, ResourceType and Tags: a runbook passing EC2
    CreateTags' DryRun is refused at CreateDocument, while the same step without it tags a VPC.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/automation-action-createtag.html
    """
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    name = ctx.unique_name("sim2real-xsvc-ctdry-")
    stage = f"stage-{name[-8:]}"
    doc_tags = [{"Key": "sim2real", "Value": CHECK}]

    vpc_id = ec2.create_vpc(
        CidrBlock="10.72.0.0/24",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))

    # A wrongful acceptance still leaves a document behind; its delete is registered up front.
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=name), "InvalidDocument"))
    got = _refusal(lambda: ssm.create_document(
        Name=name, DocumentType="Automation", DocumentFormat="JSON",
        Content=_content(True), Tags=doc_tags))
    assert got == ("InvalidDocumentContent",
                   "Unknown input names provided. Known=[ [ResourceIds, ResourceType, Tags] ], "
                   "Provided=[ [ResourceIds, Tags, DryRun] ]."), (
        f"a DryRun input on aws:createTags answered {got!r}")

    missing = _refusal(lambda: ssm.describe_document(Name=name))
    assert missing == ("InvalidDocument", f"Document with name {name} does not exist."), (
        f"the refused runbook should not exist, but DescribeDocument answered {missing!r}")

    created = ssm.create_document(Name=name, DocumentType="Automation", DocumentFormat="JSON",
                                  Content=_content(False), Tags=doc_tags)
    status = created["DocumentDescription"]["Status"]
    assert status in ("Creating", "Active"), f"the control runbook was created {status!r}"

    deadline = time.monotonic() + 60
    while ssm.describe_document(Name=name)["Document"]["Status"] != "Active":
        assert time.monotonic() < deadline, "the control runbook never became Active"
        time.sleep(1)

    execution_id = ssm.start_automation_execution(
        DocumentName=name, Parameters={"Target": [vpc_id], "Stage": [stage]},
    )["AutomationExecutionId"]
    ctx.on_cleanup(lambda: _stop_if_running(ssm, execution_id))
    ex = _wait_final(ssm, execution_id, _budget_s(ctx, 240.0, 60), 240.0)
    assert ex["AutomationExecutionStatus"] == "Success", (
        f"the control runbook ended {ex['AutomationExecutionStatus']!r}: {ex.get('FailureMessage')!r}")

    deadline = time.monotonic() + 60
    while True:
        vpc_tags = {t["Key"]: t["Value"] for t in
                    ec2.describe_vpcs(VpcIds=[vpc_id])["Vpcs"][0].get("Tags", [])}
        if vpc_tags.get("stage") == stage or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert vpc_tags.get("stage") == stage, (
        f"the VPC's stage tag reads {vpc_tags.get('stage')!r}, expected {stage!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
