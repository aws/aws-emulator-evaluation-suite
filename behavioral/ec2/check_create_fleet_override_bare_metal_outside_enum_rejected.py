"""create-fleet-override-bare-metal-outside-enum-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-fleet-override-bare-metal-outside-enum-rejected"
GROUP = "validation"
SERVICES = ["ec2"]


def _fleet_request(template_name: str, bare_metal: str, tag_value: str) -> dict:
    """An instant fleet of one on-demand unit; its override's memory range fits no instance type."""
    return {
        "Type": "instant",
        "LaunchTemplateConfigs": [{
            "LaunchTemplateSpecification": {"LaunchTemplateName": template_name, "Version": "$Latest"},
            "Overrides": [{"InstanceRequirements": {
                "VCpuCount": {"Min": 1, "Max": 1},
                "MemoryMiB": {"Min": 0, "Max": 1},
                "BareMetal": bare_metal,
            }}],
        }],
        "TargetCapacitySpecification": {"TotalTargetCapacity": 1, "DefaultTargetCapacityType": "on-demand"},
        "TagSpecifications": [{"ResourceType": "fleet", "Tags": [{"Key": "sim2real", "Value": tag_value}]}],
    }


def _public_image(ec2) -> str:
    """The newest Amazon-owned Amazon Linux 2023 x86_64 AMI in the Region."""
    images = ec2.describe_images(
        Owners=["amazon"],
        Filters=[{"Name": "name", "Values": ["al2023-ami-2023.*-kernel-6.1-x86_64"]},
                 {"Name": "state", "Values": ["available"]}],
    )["Images"]
    assert images, "no Amazon Linux 2023 x86_64 image is published in this Region"
    return max(images, key=lambda i: i["CreationDate"])["ImageId"]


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


def _delete_fleet(ec2, fleet_id: str) -> None:
    """Delete a fleet that should never have been created, terminating what it launched."""
    out = ec2.delete_fleets(FleetIds=[fleet_id], TerminateInstances=True)
    failed = out.get("UnsuccessfulFleetDeletions", [])
    if failed:
        raise AssertionError(f"fleet deletion was refused: {failed!r}")


def _refusal(ec2, request: dict, ctx) -> tuple[str, str]:
    """(code, message) of the refused CreateFleet; an accepted fleet is deleted, then raises."""
    try:
        created = ec2.create_fleet(**request)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    fleet_id = created.get("FleetId")
    if fleet_id:
        ctx.on_cleanup(lambda fid=fleet_id: _delete_fleet(ec2, fid))
    raise AssertionError(f"expected CreateFleet to be refused, but it answered {created!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateFleet refuses an override InstanceRequirements.BareMetal outside the enum, naming the
    value and listing the valid ones; the same request with an allowed value passes the enum and is
    refused later, because no instance pool fits its memory range.
    """
    ec2 = ctx.client("ec2")
    template = ctx.unique_name("sim2real-behav-lt-")
    tag_value = ctx.unique_name("sim2real-behav-fleet-")

    created = ec2.create_launch_template(
        LaunchTemplateName=template,
        LaunchTemplateData={"ImageId": _public_image(ec2), "TagSpecifications": [
            {"ResourceType": "instance", "Tags": [{"Key": "sim2real", "Value": tag_value}]}]},
        TagSpecifications=[{"ResourceType": "launch-template",
                            "Tags": [{"Key": "sim2real", "Value": tag_value}]}],
    )["LaunchTemplate"]
    ctx.on_cleanup(_teardown(
        lambda tid=created["LaunchTemplateId"]: ec2.delete_launch_template(LaunchTemplateId=tid),
        "InvalidLaunchTemplateId.NotFound",
    ))
    assert created["LaunchTemplateName"] == template, (
        f"the launch template came back named {created['LaunchTemplateName']!r}, not {template!r}"
    )

    control = _refusal(ec2, _fleet_request(template, "excluded", tag_value), ctx)
    assert control == (
        "InvalidParameterValue",
        "We couldn't find any instance pools that match your instance requirements. "
        "Change your instance requirements, and try again.",
    ), f"the same request with BareMetal 'excluded' was refused with {control!r}"

    refused = _refusal(ec2, _fleet_request(template, "sometimes", tag_value), ctx)
    assert refused == (
        "InvalidParameterValue",
        "The value 'sometimes' for BareMetal is not valid. Valid values: [included, excluded, required]",
    ), f"BareMetal 'sometimes' was refused with {refused!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
