"""instant-fleet-min-target-capacity-without-a-single-type-or-zone-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'instant-fleet-min-target-capacity-without-a-single-type-or-zone-rejected'
GROUP = 'fleet'
SERVICES = ['ec2']

_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_TYPE = "t3.nano"


def _teardown(undo, *not_found):
    """A cleanup that raises unless ``undo`` succeeds or answers one of ``not_found``."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return go


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but returned {got!r}")


def _tagged(kind, name):
    return {"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": name}]}


def _instances_tagged(ec2, name):
    ids = []
    for page in ec2.get_paginator("describe_instances").paginate(
            Filters=[{"Name": "tag:sim2real", "Values": [name]},
                     {"Name": "instance-state-name",
                      "Values": ["pending", "running", "stopping", "stopped"]}]):
        ids += [i["InstanceId"] for r in page["Reservations"] for i in r["Instances"]]
    return ids


def _fleets_tagged(ec2, name):
    ids = []
    for page in ec2.get_paginator("describe_fleets").paginate():
        ids += [f["FleetId"] for f in page["Fleets"]
                if {"Key": "sim2real", "Value": name} in f.get("Tags", [])
                and f["FleetState"] not in ("deleted", "deleted_terminating")]
    return ids


def _remove_strays(ec2, name):
    """Delete any fleet and instance this run's tag names, waiting for the instances to end."""
    fleets = _fleets_tagged(ec2, name)
    if fleets:
        ec2.delete_fleets(FleetIds=fleets, TerminateInstances=True)
    live = _instances_tagged(ec2, name)
    if live:
        ec2.terminate_instances(InstanceIds=live)
        ec2.get_waiter("instance_terminated").wait(
            InstanceIds=live, WaiterConfig={"Delay": 2, "MaxAttempts": 150})


def _zone_offering(ec2, itype):
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [itype]}])["InstanceTypeOfferings"]}
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert usable, f"no available zone offers {itype!r}; offerings {sorted(offered)!r}"
    return usable[0]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An instant fleet whose On-Demand MinTargetCapacity comes with neither SingleInstanceType
    nor SingleAvailabilityZone is refused with InvalidParameterCombination and launches nothing.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_OnDemandOptionsRequest.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-minfleet-")
    ami = ctx.client("ssm").get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", ami), f"public image parameter held {ami!r}"
    zone = _zone_offering(ec2, _TYPE)

    vpc = ec2.create_vpc(CidrBlock="10.62.0.0/16",
                         TagSpecifications=[_tagged("vpc", name)])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.62.1.0/24", AvailabilityZone=zone,
                               TagSpecifications=[_tagged("subnet", name)])["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet),
                             "InvalidSubnetID.NotFound"))
    lt = ec2.create_launch_template(
        LaunchTemplateName=name,
        LaunchTemplateData={"ImageId": ami, "InstanceType": _TYPE, "TagSpecifications": [
            _tagged("instance", name), _tagged("volume", name)]},
        TagSpecifications=[_tagged("launch-template", name)],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(LaunchTemplateId=lt),
                             "InvalidLaunchTemplateId.NotFound"))
    ctx.on_cleanup(lambda: _remove_strays(ec2, name))

    def request(on_demand, dry_run):
        return ec2.create_fleet(
            DryRun=dry_run,
            Type="instant",
            TargetCapacitySpecification={"TotalTargetCapacity": 1,
                                         "DefaultTargetCapacityType": "on-demand"},
            OnDemandOptions=on_demand,
            LaunchTemplateConfigs=[{
                "LaunchTemplateSpecification": {"LaunchTemplateId": lt, "Version": "$Latest"},
                "Overrides": [{"SubnetId": subnet}],
            }],
            TagSpecifications=[_tagged("fleet", name)],
        )

    # Legal neighbour, validated without launching: the same minimum with SingleInstanceType.
    code, message = _refusal(lambda: request(
        {"MinTargetCapacity": 1, "SingleInstanceType": True}, True))
    assert (code, message) == (
        "DryRunOperation", "Request would have succeeded, but DryRun flag is set."
    ), f"the dry run with SingleInstanceType answered {code!r}: {message!r}"

    code, message = _refusal(lambda: request({"MinTargetCapacity": 1}, False))
    assert (code, message) == (
        "InvalidParameterCombination",
        "The minimum target capacity is only available with single instance fleets or "
        "single AZ fleets.",
    ), f"MinTargetCapacity alone answered {code!r}: {message!r}"

    assert _fleets_tagged(ec2, name) == [], "the refused request left a fleet behind"
    assert _instances_tagged(ec2, name) == [], "the refused request launched instances"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
