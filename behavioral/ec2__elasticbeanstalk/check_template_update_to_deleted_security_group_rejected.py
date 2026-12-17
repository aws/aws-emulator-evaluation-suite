"""template-update-to-deleted-security-group-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "template-update-to-deleted-security-group-rejected"
GROUP = "configuration-validation"
SERVICES = ["ec2", "elasticbeanstalk"]

_NS = "aws:autoscaling:launchconfiguration"
_STACK_RE = re.compile(r"64bit Amazon Linux 2023 v[\d.]+ running Python 3\.\d+")


def _teardown(undo, *not_found: str):
    """Run ``undo()``; swallow only the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(call):
    """The ``(code, message)`` ``call`` is refused with; a call that succeeds fails the check."""
    try:
        outcome = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded with {outcome!r}")


def _once_visible(call):
    """Run ``call``, retrying while the service cannot see a group EC2 created moments ago."""
    for attempt in range(1, 9):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ConfigurationValidationException" or attempt == 8:
                raise
            time.sleep(min(2.0 * attempt, 10.0))
    raise AssertionError("unreachable: the last attempt either returns or raises")


def _saved_groups(eb, app, template):
    options = eb.describe_configuration_settings(ApplicationName=app, TemplateName=template)[
        "ConfigurationSettings"
    ][0]["OptionSettings"]
    return [o.get("Value") for o in options
            if o["Namespace"] == _NS and o["OptionName"] == "SecurityGroups"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Updating a saved template's SecurityGroups to a group EC2 has deleted is refused with a
    ConfigurationValidationException and leaves the saved group, while a live group of the VPC applies.

    Reference: https://docs.aws.amazon.com/elasticbeanstalk/latest/dg/command-options-general.html
    """
    eb = ctx.client("elasticbeanstalk")
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-xsvc-ebtu-")
    marks = [{"Key": "Name", "Value": label}, {"Key": "sim2real", "Value": CHECK}]

    vpc = ec2.create_vpc(
        CidrBlock="10.63.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": marks}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc), f"the created VPC id has the shape {vpc!r}"

    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]},
                     {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert zones, "the region lists no available zone"
    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.63.8.0/24", AvailabilityZone=zones[-1],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": marks}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound"))
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet), (
        f"the created subnet id has the shape {subnet!r}"
    )

    made = {}
    for role in ("saved", "removed", "next"):
        gid = ec2.create_security_group(
            GroupName=f"{label}-{role}", Description="sim2real template group, no ingress",
            VpcId=vpc, TagSpecifications=[{"ResourceType": "security-group", "Tags": marks}],
        )["GroupId"]
        ctx.on_cleanup(_teardown(lambda g=gid: ec2.delete_security_group(GroupId=g),
                                 "InvalidGroup.NotFound"))
        assert re.fullmatch(r"sg-[0-9a-f]{8,17}", gid), f"a created group id has the shape {gid!r}"
        made[role] = gid

    stacks = [s for s in eb.list_available_solution_stacks()["SolutionStacks"]
              if _STACK_RE.fullmatch(s)]
    assert stacks, "no 64bit Amazon Linux 2023 Python solution stack is offered"

    eb.create_application(ApplicationName=label, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(
        lambda: eb.delete_application(ApplicationName=label, TerminateEnvByForce=True)))

    template = "baseline"
    _once_visible(lambda: eb.create_configuration_template(
        ApplicationName=label, TemplateName=template, SolutionStackName=stacks[0],
        OptionSettings=[
            {"Namespace": "aws:elasticbeanstalk:environment", "OptionName": "EnvironmentType",
             "Value": "SingleInstance"},
            {"Namespace": "aws:ec2:vpc", "OptionName": "VPCId", "Value": vpc},
            {"Namespace": "aws:ec2:vpc", "OptionName": "Subnets", "Value": subnet},
            {"Namespace": _NS, "OptionName": "SecurityGroups", "Value": made["saved"]},
        ],
    ))
    ctx.on_cleanup(_teardown(
        lambda: eb.delete_configuration_template(ApplicationName=label, TemplateName=template)))
    saved = _saved_groups(eb, label, template)
    assert saved == [made["saved"]], f"the new template saved {len(saved)} SecurityGroups values"

    removed = made["removed"]
    ec2.delete_security_group(GroupId=removed)
    lookup = _refused(lambda: ec2.describe_security_groups(GroupIds=[removed]))
    assert lookup == ("InvalidGroup.NotFound", f"The security group '{removed}' does not exist"), (
        f"EC2 answered the deleted group with {lookup!r}"
    )

    def point_at(group_id):
        return eb.update_configuration_template(
            ApplicationName=label, TemplateName=template,
            OptionSettings=[{"Namespace": _NS, "OptionName": "SecurityGroups", "Value": group_id}],
        )

    got = _refused(lambda: point_at(removed))
    assert got == (
        "ConfigurationValidationException",
        f"Configuration validation exception: Invalid option value: '{removed}' (Namespace: "
        f"'{_NS}', OptionName: 'SecurityGroups'): The security group having id '{removed}' "
        "does not exist",
    ), f"the update naming a deleted group was refused with {got!r}"
    kept = _saved_groups(eb, label, template)
    assert kept == [made["saved"]], (
        f"after the refused update the template holds {kept!r} instead of the saved group"
    )

    _once_visible(lambda: point_at(made["next"]))
    moved = _saved_groups(eb, label, template)
    assert moved == [made["next"]], (
        f"the same update naming a live group left the template holding {moved!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
