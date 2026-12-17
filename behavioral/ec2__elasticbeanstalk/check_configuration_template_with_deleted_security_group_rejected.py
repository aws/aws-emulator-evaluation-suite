"""configuration-template-with-deleted-security-group-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "configuration-template-with-deleted-security-group-rejected"
GROUP = "configuration-templates"
SERVICES = ["ec2", "elasticbeanstalk"]

_LC = "aws:autoscaling:launchconfiguration"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _group(ec2, vpc_id, name, tag_list):
    return ec2.create_security_group(
        GroupName=name,
        Description="sim2real instance group",
        VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": tag_list}],
    )["GroupId"]


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A configuration template whose instance SecurityGroups names a group EC2 has deleted is
    refused and not saved, while the same template naming a live group of the VPC is saved.

    Reference: https://docs.aws.amazon.com/elasticbeanstalk/latest/dg/command-options-general.html
    """
    eb = ctx.client("elasticbeanstalk")
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-ebsg-")
    tag_list = [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": CHECK}]

    vpc_id = ec2.create_vpc(
        CidrBlock="10.84.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": tag_list}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    zone = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[
                {"Name": "state", "Values": ["available"]},
                {"Name": "zone-type", "Values": ["availability-zone"]},
            ]
        )["AvailabilityZones"]
    )[0]
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id,
        CidrBlock="10.84.1.0/24",
        AvailabilityZone=zone,
        TagSpecifications=[{"ResourceType": "subnet", "Tags": tag_list}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(
        _teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound")
    )
    live = _group(ec2, vpc_id, f"{name}-live", tag_list)
    ctx.on_cleanup(
        _teardown(lambda: ec2.delete_security_group(GroupId=live), "InvalidGroup.NotFound")
    )
    gone = _group(ec2, vpc_id, f"{name}-gone", tag_list)
    ctx.on_cleanup(
        _teardown(lambda: ec2.delete_security_group(GroupId=gone), "InvalidGroup.NotFound")
    )
    ec2.delete_security_group(GroupId=gone)
    missing = _refusal(lambda: ec2.describe_security_groups(GroupIds=[gone]))
    assert missing == ("InvalidGroup.NotFound", f"The security group '{gone}' does not exist"), (
        f"EC2 answered the deleted group with {missing!r}"
    )

    stacks = eb.list_available_solution_stacks()["SolutionStacks"]
    preferred = [s for s in stacks if "Amazon Linux 2023" in s and "running Python" in s]
    assert preferred, f"no Amazon Linux 2023 Python solution stack among {len(stacks)} stacks"

    eb.create_application(ApplicationName=name, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: eb.delete_application(ApplicationName=name, TerminateEnvByForce=True))

    def template(template_name, group_id):
        return eb.create_configuration_template(
            ApplicationName=name,
            TemplateName=template_name,
            SolutionStackName=preferred[0],
            OptionSettings=[
                {"Namespace": "aws:elasticbeanstalk:environment", "OptionName": "EnvironmentType",
                 "Value": "SingleInstance"},
                {"Namespace": "aws:ec2:vpc", "OptionName": "VPCId", "Value": vpc_id},
                {"Namespace": "aws:ec2:vpc", "OptionName": "Subnets", "Value": subnet_id},
                {"Namespace": _LC, "OptionName": "SecurityGroups", "Value": group_id},
            ],
        )

    got = _refusal(lambda: template("deleted-group", gone))
    assert got == (
        "ConfigurationValidationException",
        f"Configuration validation exception: Invalid option value: '{gone}' (Namespace: "
        f"'{_LC}', OptionName: 'SecurityGroups'): The security group having id '{gone}' "
        "does not exist",
    ), (
        f"a template naming a deleted security group was refused with {got!r}"
    )
    absent = _refusal(
        lambda: eb.describe_configuration_settings(ApplicationName=name, TemplateName="deleted-group")
    )
    assert absent == (
        "InvalidParameterValue", f"No Configuration Template named '{name}/deleted-group' found."
    ), f"reading the refused template answered {absent!r}"

    created = template("live-group", live)
    ctx.on_cleanup(
        lambda: eb.delete_configuration_template(ApplicationName=name, TemplateName="live-group")
    )
    assert created["TemplateName"] == "live-group", f"the control came back as {created!r}"
    options = eb.describe_configuration_settings(ApplicationName=name, TemplateName="live-group")[
        "ConfigurationSettings"
    ][0]["OptionSettings"]
    groups = [
        o.get("Value") for o in options if o["Namespace"] == _LC and o["OptionName"] == "SecurityGroups"
    ]
    assert groups == [live], f"the saved template's SecurityGroups settings are {groups!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
