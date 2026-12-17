"""create-fleet-excluded-instance-type-off-pattern-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-fleet-excluded-instance-type-off-pattern-rejected"
GROUP = "error-semantics"
SERVICES = ["ec2"]

# One character outside [a-zA-Z0-9.*-] appended to a valid instance type name.
_OFF_PATTERN = "t3.micro!"
_IMAGE_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_EXPECTED_CODE = "InvalidParameterValue"
_EXPECTED_MESSAGE = f"ExcludedInstanceTypes contains invalid value {_OFF_PATTERN}."
# The same family as a wildcard: every character is in the allowed set.
_LEGAL_NEIGHBOUR = "t3.*"
_RANGE_MESSAGE = "vCpuCount.Min must be less than or equal to vCpuCount.Max."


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


def _refusal(fn, on_success):
    """``(code, message)`` of the error ``fn`` raises; a success is undone, then raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    on_success(result)
    raise AssertionError(f"expected CreateFleet to be refused, but it succeeded: {result!r}")


def _fleets_tagged(ec2, value):
    """Ids of every fleet whose Name tag is ``value``, across all pages."""
    found = []
    pages = ec2.get_paginator("describe_fleets").paginate(
        Filters=[{"Name": "tag:Name", "Values": [value]}]
    )
    for page in pages:
        found.extend(f["FleetId"] for f in page["Fleets"])
    return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateFleet refuses an attribute-based override whose ExcludedInstanceTypes entry holds a
    character outside letters, digits, '.', '*' and '-' with InvalidParameterValue, while a legal
    wildcard entry passes that check, and no fleet carrying the request's tag exists afterwards."""
    ec2 = ctx.client("ec2")
    lt_name = ctx.unique_name("sim2real-behav-lt-")
    fleet_name = ctx.unique_name("sim2real-behav-fleet-")

    image_id = ctx.client("ssm").get_parameter(Name=_IMAGE_PARAMETER)["Parameter"]["Value"]
    lt_id = ec2.create_launch_template(
        LaunchTemplateName=lt_name,
        LaunchTemplateData={"ImageId": image_id},
        TagSpecifications=[{"ResourceType": "launch-template",
                            "Tags": [{"Key": "Name", "Value": lt_name}]}],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(LaunchTemplateId=lt_id),
                             "InvalidLaunchTemplateId.NotFound"))

    def _undo(result):
        fid = result.get("FleetId")
        if fid:
            ctx.on_cleanup(lambda: ec2.delete_fleets(FleetIds=[fid], TerminateInstances=True))

    def _create(excluded, vcpu_min):
        return lambda: ec2.create_fleet(
            Type="instant",
            TargetCapacitySpecification={"TotalTargetCapacity": 1,
                                         "DefaultTargetCapacityType": "on-demand"},
            LaunchTemplateConfigs=[{
                "LaunchTemplateSpecification": {"LaunchTemplateId": lt_id, "Version": "$Latest"},
                "Overrides": [{"InstanceRequirements": {
                    # No instance type has 1 MiB of memory, so a wrongly accepted request
                    # has nothing it could launch.
                    "VCpuCount": {"Min": vcpu_min, "Max": 1},
                    "MemoryMiB": {"Min": 1, "Max": 1},
                    "ExcludedInstanceTypes": [excluded],
                }}],
            }],
            TagSpecifications=[{"ResourceType": "fleet",
                                "Tags": [{"Key": "Name", "Value": fleet_name}]}],
        )

    code, message = _refusal(_create(_OFF_PATTERN, 1), _undo)
    assert (code, message) == (_EXPECTED_CODE, _EXPECTED_MESSAGE), (
        f"expected {(_EXPECTED_CODE, _EXPECTED_MESSAGE)!r}, got {(code, message)!r}"
    )

    # The legal wildcard neighbour clears the pattern check, so the same request is refused
    # instead for a vCPU range whose minimum exceeds its maximum.
    code, message = _refusal(_create(_LEGAL_NEIGHBOUR, 2), _undo)
    assert (code, message) == (_EXPECTED_CODE, _RANGE_MESSAGE), (
        f"expected {(_EXPECTED_CODE, _RANGE_MESSAGE)!r}, got {(code, message)!r}"
    )

    leaked = _fleets_tagged(ec2, fleet_name)
    assert leaked == [], f"the refused request left {len(leaked)} fleet(s) carrying its tag"

    # The template the request named is untouched by the refusal.
    versions = ec2.describe_launch_template_versions(LaunchTemplateId=lt_id)["LaunchTemplateVersions"]
    assert [v["VersionNumber"] for v in versions] == [1], (
        f"expected only version 1 of the template, got {[v['VersionNumber'] for v in versions]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
