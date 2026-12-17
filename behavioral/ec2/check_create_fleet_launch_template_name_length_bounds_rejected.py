"""create-fleet-launch-template-name-length-bounds-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-fleet-launch-template-name-length-bounds-rejected"
GROUP = "validation"
SERVICES = ["ec2"]

_MALFORMED = (
    "A launch template name must be between 3 and 128 characters, and may contain letters, "
    "numbers, and the following characters: - ( ) . / _."
)


def _fleet_refusal(ctx, ec2, template_name: str) -> tuple:
    """(code, message) CreateFleet answers for ``template_name``; a fleet it makes is deleted."""
    try:
        made = ec2.create_fleet(
            Type="instant",
            LaunchTemplateConfigs=[{
                "LaunchTemplateSpecification": {"LaunchTemplateName": template_name, "Version": "$Latest"},
            }],
            TargetCapacitySpecification={"TotalTargetCapacity": 1, "DefaultTargetCapacityType": "on-demand"},
            TagSpecifications=[{"ResourceType": "fleet", "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
        )
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    fleet_id = made.get("FleetId")
    if fleet_id:
        ctx.on_cleanup(lambda fid=fleet_id: ec2.delete_fleets(FleetIds=[fid], TerminateInstances=True))
    raise AssertionError(
        f"CreateFleet accepted a {len(template_name)}-character template name: "
        f"fleet {'present' if fleet_id else 'absent'}, errors {made.get('Errors')!r}"
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateFleet refuses a launch template name shorter than 3 or longer than 128 characters,
    while 3- and 128-character names pass that bound and are refused only as templates that do not exist.
    """
    # The SDK's own length check would stop the short name before it is sent.
    ec2 = ctx.client("ec2", config=Config(parameter_validation=False))
    stem = ctx.unique_name("sim2real-behav-lt-")
    short, at_min = stem[-2:], stem[-3:]
    at_max = (stem + "x" * 128)[:128]
    too_long = at_max + "x"

    for name in (short, too_long):
        code, message = _fleet_refusal(ctx, ec2, name)
        assert code == "InvalidLaunchTemplateName.MalformedException", (
            f"{len(name)}-character name: code {code!r}, message {message!r}"
        )
        assert message == _MALFORMED, f"{len(name)}-character name: message {message!r}"

    for name in (at_min, at_max):
        code, message = _fleet_refusal(ctx, ec2, name)
        assert code == "InvalidLaunchTemplateName.NotFoundException", (
            f"{len(name)}-character name: code {code!r}, message {message!r}"
        )
        expected = f"The specified launch template, with template name {name}, does not exist."
        assert message == expected, f"{len(name)}-character name: message {message!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
