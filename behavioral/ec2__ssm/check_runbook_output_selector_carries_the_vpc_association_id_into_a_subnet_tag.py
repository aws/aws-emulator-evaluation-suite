"""runbook-output-selector-carries-the-vpc-association-id-into-a-subnet-tag."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "runbook-output-selector-carries-the-vpc-association-id-into-a-subnet-tag"
GROUP = "automation"
SERVICES = ["ec2", "ssm"]

_ENDED = {"Success", "Failed", "TimedOut", "Cancelled", "CompletedWithSuccess", "CompletedWithFailure"}
_CIDR = "10.63.0.0/16"


def _undo(fn, *gone: str):
    """Cleanup calling ``fn``; any error except the resource's not-found codes is raised."""

    def go() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return go


def _deadline(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    budget = cap_s if left is None else max(10.0, min(cap_s, left - 30.0))
    return time.monotonic() + budget


def _runbook() -> str:
    """Read the VPC through EC2, then tag the subnet with what that read selected."""
    return json.dumps({
        "schemaVersion": "0.3",
        "description": "Copy the VPC's primary CIDR association onto one of its subnets",
        "parameters": {
            "VpcId": {"type": "String", "allowedPattern": "^vpc-[0-9a-f]{8,17}$"},
            "SubnetId": {"type": "String", "allowedPattern": "^subnet-[0-9a-f]{8,17}$"},
        },
        "mainSteps": [
            {
                "name": "readVpc",
                "action": "aws:executeAwsApi",
                "inputs": {"Service": "ec2", "Api": "DescribeVpcs", "VpcIds": ["{{ VpcId }}"]},
                "outputs": [
                    {"Name": "Cidr", "Selector": "$.Vpcs[0].CidrBlock", "Type": "String"},
                    {"Name": "Association", "Selector": "$.Vpcs[0].CidrBlockAssociationSet[0].AssociationId",
                     "Type": "String"},
                ],
            },
            {
                "name": "stampSubnet",
                "action": "aws:createTags",
                "inputs": {
                    "ResourceType": "EC2",
                    "ResourceIds": ["{{ SubnetId }}"],
                    "Tags": [{"Key": "vpc-cidr", "Value": "{{ readVpc.Cidr }}"},
                             {"Key": "vpc-association", "Value": "{{ readVpc.Association }}"}],
                },
            },
        ],
        "outputs": ["readVpc.Cidr", "readVpc.Association"],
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


def _first_zone(ec2) -> str:
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}, {"Name": "zone-type", "Values": ["availability-zone"]}]
    )["AvailabilityZones"])
    assert zones, "the Region lists no available availability zone"
    return zones[0]


def _subnet_tags(ctx, ec2, subnet_id: str, want: dict) -> dict:
    """The subnet's tags once they hold ``want``; the last read if they never do."""
    end = _deadline(ctx, 60.0)
    while True:
        got = {t["Key"]: t["Value"] for t in ec2.describe_subnets(SubnetIds=[subnet_id])["Subnets"][0].get("Tags", [])}
        if all(got.get(k) == v for k, v in want.items()) or time.monotonic() >= end:
            return got
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An aws:executeAwsApi DescribeVpcs step's JSONPath outputs carry the VPC's CIDR and its
    EC2-minted association id to a later createTags step, which writes them onto the subnet.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/automation-action-executeAwsApi.html
    """
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    name = ctx.unique_name("sim2real-xsvc-selector-")
    tag = [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}]

    vpc = ec2.create_vpc(CidrBlock=_CIDR, TagSpecifications=[{"ResourceType": "vpc", "Tags": tag}])["Vpc"]
    vpc_id = vpc["VpcId"]
    ctx.on_cleanup(_undo(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"CreateVpc returned id of shape {len(vpc_id)} chars"
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.63.4.0/24", AvailabilityZone=_first_zone(ec2),
                                  TagSpecifications=[{"ResourceType": "subnet", "Tags": tag}])["Subnet"]["SubnetId"]
    ctx.on_cleanup(_undo(lambda s=subnet_id: ec2.delete_subnet(SubnetId=s), "InvalidSubnetID.NotFound"))

    described = ec2.describe_vpcs(VpcIds=[vpc_id])["Vpcs"][0]["CidrBlockAssociationSet"]
    assert [a["CidrBlock"] for a in described] == [_CIDR], f"the VPC lists CIDR associations {described!r}"
    association = described[0]["AssociationId"]
    assert re.fullmatch(r"vpc-cidr-assoc-[0-9a-f]{8,17}", association), (
        f"the CIDR association id has shape {len(association)} chars"
    )

    ssm.create_document(Name=name, Content=_runbook(), DocumentType="Automation", DocumentFormat="JSON",
                        Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_undo(lambda n=name: ssm.delete_document(Name=n), "InvalidDocument"))
    _wait_active(ctx, ssm, name)

    run_id = ssm.start_automation_execution(
        DocumentName=name, Parameters={"VpcId": [vpc_id], "SubnetId": [subnet_id]}
    )["AutomationExecutionId"]
    end = _deadline(ctx, 240.0)
    while True:
        ex = ssm.get_automation_execution(AutomationExecutionId=run_id)["AutomationExecution"]
        if ex["AutomationExecutionStatus"] in _ENDED:
            break
        assert time.monotonic() < end, f"the run stayed {ex['AutomationExecutionStatus']!r}"
        time.sleep(2)
    assert ex["AutomationExecutionStatus"] == "Success", (
        f"the run ended {ex['AutomationExecutionStatus']!r}: {ex.get('FailureMessage')!r}"
    )
    assert [(s["StepName"], s["StepStatus"]) for s in ex["StepExecutions"]] == [
        ("readVpc", "Success"), ("stampSubnet", "Success")
    ], f"steps were {[(s['StepName'], s['StepStatus']) for s in ex['StepExecutions']]!r}"
    outputs = ex.get("Outputs", {})
    assert outputs.get("readVpc.Cidr") == [_CIDR], f"the run's Cidr output is {outputs.get('readVpc.Cidr')!r}"
    assert outputs.get("readVpc.Association") == [association], (
        "the run's Association output is not the association id EC2 lists for the VPC"
    )

    want = {"vpc-cidr": _CIDR, "vpc-association": association}
    got = _subnet_tags(ctx, ec2, subnet_id, want)
    assert {k: got.get(k) for k in want} == want, (
        f"the subnet's copied tags read cidr={got.get('vpc-cidr')!r}, "
        f"association {'matches' if got.get('vpc-association') == association else 'differs'}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
