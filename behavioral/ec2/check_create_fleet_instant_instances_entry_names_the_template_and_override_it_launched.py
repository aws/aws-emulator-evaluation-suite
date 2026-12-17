"""create-fleet-instant-instances-entry-names-the-template-and-override-it-launched."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-fleet-instant-instances-entry-names-the-template-and-override-it-launched"
GROUP = "fleet"
SERVICES = ["ec2"]

_TYPES = ["t3.micro", "t3.small"]
_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _states(ec2, ids: list[str]) -> dict[str, str]:
    """Each instance's state name, read by id."""
    out: dict[str, str] = {}
    for resv in ec2.describe_instances(InstanceIds=ids)["Reservations"]:
        for inst in resv["Instances"]:
            out[inst["InstanceId"]] = inst["State"]["Name"]
    return out


def _terminate(ec2, ids: list[str]):
    """Terminate ``ids`` and wait, with backoff, until each reads terminated."""

    def undo() -> None:
        ec2.terminate_instances(InstanceIds=ids)
        deadline = time.monotonic() + 600.0
        pause = 2.0
        while True:
            states = _states(ec2, ids)
            if all(states.get(i) == "terminated" for i in ids):
                return
            if time.monotonic() > deadline:
                raise AssertionError(f"instances still not terminated after 600 s: {sorted(states.values())!r}")
            time.sleep(pause)
            pause = min(pause * 1.5, 10.0)

    return _teardown(undo, "InvalidInstanceID.NotFound")


def _delete_fleet(ec2, fleet_id: str) -> None:
    """Delete the fleet; a deletion it reports unsuccessful raises unless the fleet is already gone."""
    failed = ec2.delete_fleets(FleetIds=[fleet_id], TerminateInstances=True).get("UnsuccessfulFleetDeletions", [])
    codes = {f["Error"]["Code"] for f in failed}
    if codes - {"fleetIdDoesNotExist"}:
        raise AssertionError(f"DeleteFleets left the fleet undeleted: {failed!r}")


def _tags(name: str) -> list[dict]:
    return [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": CHECK}]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An instant CreateFleet with the prioritized strategy launches the priority-1 override and answers
    the template and override used, the lifecycle and the instance ids; DescribeInstances shows
    those instances with that type, subnet and template.
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-fleet-inst-")
    net = ctx.network()
    offered: set[str] = set()
    for itype in _TYPES:
        offered_here = {
            o["Location"] for o in ec2.describe_instance_type_offerings(
                LocationType="availability-zone", Filters=[{"Name": "instance-type", "Values": [itype]}]
            )["InstanceTypeOfferings"]
        }
        offered = offered_here if not offered else offered & offered_here
    zones = [z for z in net.availability_zones if z in offered]
    assert zones, f"no zone of the run's network offers both {_TYPES!r}: {net.availability_zones!r}"
    subnet_id = net.subnets[zones[0]]

    ami = ctx.client("ssm").get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", ami), f"{_AMI_PARAM} resolved to {ami!r}"

    lt = ec2.create_launch_template(
        LaunchTemplateName=name,
        LaunchTemplateData={
            "ImageId": ami,
            "SecurityGroupIds": [net.security_group_id],
            "TagSpecifications": [
                {"ResourceType": "instance", "Tags": _tags(name)},
                {"ResourceType": "volume", "Tags": _tags(name)},
            ],
        },
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": _tags(name)}],
    )["LaunchTemplate"]
    lt_id = lt["LaunchTemplateId"]
    ctx.on_cleanup(_teardown(
        lambda: ec2.delete_launch_template(LaunchTemplateId=lt_id), "InvalidLaunchTemplateId.NotFound"
    ))
    assert re.fullmatch(r"lt-[0-9a-f]{8,17}", lt_id), f"launch template id has an unexpected shape: {lt_id!r}"

    overrides = [
        {"InstanceType": itype, "SubnetId": subnet_id, "Priority": float(rank)}
        for rank, itype in enumerate(_TYPES, start=1)
    ]
    resp = ec2.create_fleet(
        Type="instant",
        LaunchTemplateConfigs=[{
            "LaunchTemplateSpecification": {"LaunchTemplateId": lt_id, "Version": "1"},
            "Overrides": overrides,
        }],
        TargetCapacitySpecification={"TotalTargetCapacity": 1, "DefaultTargetCapacityType": "on-demand"},
        OnDemandOptions={"AllocationStrategy": "prioritized"},
        TagSpecifications=[
            {"ResourceType": "fleet", "Tags": _tags(name)},
            {"ResourceType": "instance", "Tags": _tags(name)},
        ],
    )
    fleet_id = resp["FleetId"]
    ctx.on_cleanup(lambda: _delete_fleet(ec2, fleet_id))
    launched = [i for entry in resp.get("Instances", []) for i in entry.get("InstanceIds", [])]
    if launched:
        ctx.on_cleanup(_terminate(ec2, launched))
    assert re.fullmatch(r"fleet-[0-9a-f-]{8,40}", fleet_id), f"fleet id has an unexpected shape: {fleet_id!r}"
    assert resp.get("Errors", []) == [], f"the instant fleet reported launch errors: {resp.get('Errors')!r}"

    entries = resp["Instances"]
    assert len(entries) == 1 and len(launched) == 1, (
        f"one unit of capacity came back as {len(entries)} entries holding {len(launched)} instances"
    )
    entry = entries[0]
    assert entry["Lifecycle"] == "on-demand", f"the entry's Lifecycle is {entry.get('Lifecycle')!r}"
    spec = entry["LaunchTemplateAndOverrides"]["LaunchTemplateSpecification"]
    assert spec["LaunchTemplateId"] == lt_id, "the entry names another launch template"
    assert spec["Version"] == "1", f"the entry names launch template version {spec.get('Version')!r}"
    used = entry["LaunchTemplateAndOverrides"]["Overrides"]
    assert used["InstanceType"] == _TYPES[0], (
        f"the prioritized fleet used the override for {used.get('InstanceType')!r}, priority 1 is {_TYPES[0]!r}"
    )
    assert used["SubnetId"] == subnet_id, "the entry's override names another subnet"
    assert entry["InstanceType"] == used["InstanceType"], (
        f"the entry launched {entry['InstanceType']!r} under an override for {used['InstanceType']!r}"
    )
    instance_id = launched[0]
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", instance_id), f"instance id has an unexpected shape: {instance_id!r}"

    deadline = time.monotonic() + 120.0
    while True:
        try:
            resv = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
                raise
            resv = []
        if resv:
            break
        assert time.monotonic() < deadline, "DescribeInstances never returned the instance the fleet launched"
        time.sleep(2)
    inst = resv[0]["Instances"][0]
    assert inst["InstanceType"] == used["InstanceType"], (
        f"DescribeInstances reads type {inst['InstanceType']!r}, the fleet answered {used['InstanceType']!r}"
    )
    assert inst["SubnetId"] == subnet_id, "DescribeInstances places the instance in another subnet"
    assert "InstanceLifecycle" not in inst, f"an on-demand launch reads lifecycle {inst.get('InstanceLifecycle')!r}"
    pairs = {t["Key"]: t["Value"] for t in inst.get("Tags", [])}
    assert pairs.get("aws:ec2launchtemplate:id") == lt_id, "the instance does not carry its launch template id tag"
    assert pairs.get("aws:ec2launchtemplate:version") == "1", (
        f"the instance carries launch template version tag {pairs.get('aws:ec2launchtemplate:version')!r}"
    )
    assert pairs.get("aws:ec2:fleet-id") == fleet_id, "the instance does not carry its fleet id tag"
    assert pairs.get("Name") == name, "the instance lacks the Name tag the fleet request set"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
