"""runbook-delete-vpc-step-rejected-while-a-subnet-remains."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "runbook-delete-vpc-step-rejected-while-a-subnet-remains"
GROUP = "automation"
SERVICES = ["ec2", "ssm"]

_ENDED = {"Success", "Failed", "TimedOut", "Cancelled", "CompletedWithSuccess", "CompletedWithFailure"}


def _undo(fn, *gone: str):
    """Cleanup calling ``fn``; any error except the resource's not-found codes is raised."""

    def go() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return go


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded: {out!r}")


def _deadline(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    budget = cap_s if left is None else max(10.0, min(cap_s, left - 30.0))
    return time.monotonic() + budget


def _runbook() -> str:
    return json.dumps({
        "schemaVersion": "0.3",
        "description": "Delete the VPC it is given through the EC2 API",
        "parameters": {"VpcId": {"type": "String", "allowedPattern": "^vpc-[0-9a-f]{8,17}$"}},
        "mainSteps": [{
            "name": "dropVpc",
            "action": "aws:executeAwsApi",
            "inputs": {"Service": "ec2", "Api": "DeleteVpc", "VpcId": "{{ VpcId }}"},
        }],
    })


def _wait_active(ctx, ssm, name: str) -> None:
    end = _deadline(ctx, 120.0)
    while True:
        status = ssm.describe_document(Name=name)["Document"]["Status"]
        if status == "Active":
            return
        assert status == "Creating", f"runbook {name} went to status {status!r}"
        assert time.monotonic() < end, f"runbook {name} stayed {status!r}"
        time.sleep(2)


def _run_to_end(ctx, ssm, name: str, vpc_id: str) -> dict:
    run_id = ssm.start_automation_execution(DocumentName=name, Parameters={"VpcId": [vpc_id]})[
        "AutomationExecutionId"
    ]
    end = _deadline(ctx, 240.0)
    while True:
        ex = ssm.get_automation_execution(AutomationExecutionId=run_id)["AutomationExecution"]
        if ex["AutomationExecutionStatus"] in _ENDED:
            return ex
        assert time.monotonic() < end, f"the run stayed {ex['AutomationExecutionStatus']!r}"
        time.sleep(2)


def _first_zone(ec2) -> str:
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}, {"Name": "zone-type", "Values": ["availability-zone"]}]
    )["AvailabilityZones"])
    assert zones, "the Region lists no available availability zone"
    return zones[0]


def _subnet_gone(ctx, ec2, subnet_id: str) -> None:
    end = _deadline(ctx, 90.0)
    while True:
        listed = ec2.describe_subnets(Filters=[{"Name": "subnet-id", "Values": [subnet_id]}])["Subnets"]
        if not listed:
            return
        assert time.monotonic() < end, "the deleted subnet is still listed"
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A runbook step calling DeleteVpc on a VPC that still holds a subnet fails with EC2's
    DependencyViolation and the VPC survives; once the subnet is gone the same run deletes it.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/automation-action-executeAwsApi.html
    """
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    name = ctx.unique_name("sim2real-xsvc-dropvpc-")
    tag = [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}]

    vpc_id = ec2.create_vpc(CidrBlock="10.62.0.0/16",
                            TagSpecifications=[{"ResourceType": "vpc", "Tags": tag}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_undo(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"CreateVpc returned id of shape {len(vpc_id)} chars"
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.62.1.0/24", AvailabilityZone=_first_zone(ec2),
                                  TagSpecifications=[{"ResourceType": "subnet", "Tags": tag}])["Subnet"]["SubnetId"]
    ctx.on_cleanup(_undo(lambda s=subnet_id: ec2.delete_subnet(SubnetId=s), "InvalidSubnetID.NotFound"))

    ssm.create_document(Name=name, Content=_runbook(), DocumentType="Automation", DocumentFormat="JSON",
                        Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_undo(lambda n=name: ssm.delete_document(Name=n), "InvalidDocument"))
    _wait_active(ctx, ssm, name)

    refused = _run_to_end(ctx, ssm, name, vpc_id)
    steps = refused["StepExecutions"]
    assert refused["AutomationExecutionStatus"] == "Failed", (
        f"the run against a VPC with a subnet ended {refused['AutomationExecutionStatus']!r}"
    )
    assert [(s["StepName"], s["StepStatus"]) for s in steps] == [("dropVpc", "Failed")], (
        f"steps were {[(s['StepName'], s['StepStatus']) for s in steps]!r}"
    )
    details = steps[0].get("FailureDetails", {})
    ec2_error = (
        "An error occurred (DependencyViolation) when calling the DeleteVpc operation: "
        f"The vpc '{vpc_id}' has dependencies and cannot be deleted."
    )
    assert details.get("FailureStage") == "Invocation", f"the step failed at stage {details.get('FailureStage')!r}"
    assert details.get("Details", {}).get("VerificationErrorMessage") == [ec2_error], (
        f"the step reports EC2's refusal as {str(details.get('Details')).replace(vpc_id, '<vpc>')!r}"
    )
    still = ec2.describe_vpcs(VpcIds=[vpc_id])["Vpcs"]
    assert [v["State"] for v in still] == ["available"], f"after the refused step the VPC reads {still!r}"

    ec2.delete_subnet(SubnetId=subnet_id)
    _subnet_gone(ctx, ec2, subnet_id)

    done = _run_to_end(ctx, ssm, name, vpc_id)
    assert done["AutomationExecutionStatus"] == "Success", (
        f"the run on the emptied VPC ended {done['AutomationExecutionStatus']!r}: {done.get('FailureMessage')!r}"
    )
    got = _refusal(lambda: ec2.describe_vpcs(VpcIds=[vpc_id]))
    gone = ("InvalidVpcID.NotFound", f"The vpc ID '{vpc_id}' does not exist")
    assert got == gone, (
        f"reading the VPC the runbook deleted gave {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
