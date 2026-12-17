"""create-fleet-unsupported-baseline-family-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-fleet-unsupported-baseline-family-rejected"
GROUP = "attribute-based-selection"
SERVICES = ["ec2"]

_UNSUPPORTED_FAMILY = "m1"
_SUPPORTED_FAMILY = "c6i"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _requirements(family: str) -> dict:
    return {
        "VCpuCount": {"Min": 2, "Max": 4},
        "MemoryMiB": {"Min": 4096, "Max": 16384},
        "BaselinePerformanceFactors": {"Cpu": {"References": [{"InstanceFamily": family}]}},
    }


def _ami(ec2) -> str:
    listed = ec2.describe_images(
        Owners=["amazon"],
        Filters=[{"Name": "name", "Values": ["al2023-ami-2023.*-kernel-6.1-x86_64"]},
                 {"Name": "state", "Values": ["available"]}],
    )["Images"]
    assert listed, "no public Amazon Linux 2023 x86_64 image is listed here"
    return max(listed, key=lambda i: i["CreationDate"])["ImageId"]


def _drop_fleet(ctx, ec2, fleet_id: str, instance_ids: list) -> None:
    """Delete a fleet that was wrongly accepted, terminating what it launched, and wait for that."""
    ec2.delete_fleets(FleetIds=[fleet_id], TerminateInstances=True)
    if not instance_ids:
        return
    left = ctx.time_left()
    deadline = time.monotonic() + (300.0 if left is None else max(5.0, min(300.0, left - 30.0)))
    while True:
        reservations = ec2.describe_instances(InstanceIds=instance_ids)["Reservations"]
        states = {i["State"]["Name"] for r in reservations for i in r["Instances"]}
        if states == {"terminated"}:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"fleet instances {instance_ids!r} still {sorted(states)!r}")
        time.sleep(2.0)


def _refused(ctx, ec2, fn):
    """(code, message) of the refused CreateFleet; an accepted one is torn down, then raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    fleet_id = result.get("FleetId")
    launched = [i for group in result.get("Instances", []) for i in group.get("InstanceIds", [])]
    if fleet_id:
        ctx.on_cleanup(lambda: _drop_fleet(ctx, ec2, fleet_id, launched))
    raise AssertionError(
        f"CreateFleet was expected to be refused; it answered fleet {fleet_id!r}, "
        f"{len(launched)} instance(s), errors {result.get('Errors')!r}"
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateFleet refuses instance requirements whose CPU baseline names a family unsupported for
    performance protection as matching no instance pools, and launches nothing from its template; the
    control is that the same requirements with a supported baseline family select instance types.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_PerformanceFactorReferenceRequest.html
    """
    ec2 = ctx.client("ec2")
    net = ctx.network()
    label = [{"Key": "sim2real", "Value": "fleet-unsupported-baseline"}]

    template_name = ctx.unique_name("sim2real-fleet-baseline-")
    template_id = ec2.create_launch_template(
        LaunchTemplateName=template_name,
        LaunchTemplateData={"ImageId": _ami(ec2), "TagSpecifications": [
            {"ResourceType": "instance", "Tags": label}, {"ResourceType": "volume", "Tags": label}]},
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": label}],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(LaunchTemplateId=template_id),
                             "InvalidLaunchTemplateId.NotFound"))
    assert re.fullmatch(r"lt-[0-9a-f]{8,17}", template_id), f"launch template id {template_id!r}"

    supported = [t["InstanceType"] for p in ec2.get_paginator(
        "get_instance_types_from_instance_requirements").paginate(
        ArchitectureTypes=["x86_64"], VirtualizationTypes=["hvm"],
        InstanceRequirements=_requirements(_SUPPORTED_FAMILY)) for t in p.get("InstanceTypes", [])]
    assert supported, f"requirements with a {_SUPPORTED_FAMILY} baseline must resolve to instance types"

    got = _refused(ctx, ec2, lambda: ec2.create_fleet(
        Type="instant",
        LaunchTemplateConfigs=[{
            "LaunchTemplateSpecification": {"LaunchTemplateId": template_id, "Version": "$Latest"},
            "Overrides": [{"SubnetId": net.subnet_ids[0],
                           "InstanceRequirements": _requirements(_UNSUPPORTED_FAMILY)}],
        }],
        TargetCapacitySpecification={"TotalTargetCapacity": 1, "DefaultTargetCapacityType": "on-demand"},
        TagSpecifications=[{"ResourceType": "fleet", "Tags": label}],
    ))
    assert got == (
        "InvalidParameterValue",
        "We couldn't find any instance pools that match your instance requirements. "
        "Change your instance requirements, and try again.",
    ), (
        f"a {_UNSUPPORTED_FAMILY} baseline answered {got!r}"
    )

    pages = ec2.get_paginator("describe_instances").paginate(Filters=[
        {"Name": "tag:aws:ec2launchtemplate:id", "Values": [template_id]},
        {"Name": "instance-state-name", "Values": ["pending", "running"]}])
    started = sorted(i["InstanceId"] for p in pages for r in p["Reservations"] for i in r["Instances"])
    assert started == [], f"a refused fleet must launch nothing from its template, found {started!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
