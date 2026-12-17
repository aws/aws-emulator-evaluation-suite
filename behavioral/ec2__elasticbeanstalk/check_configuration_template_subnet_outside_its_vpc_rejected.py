"""configuration-template-subnet-outside-its-vpc-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "configuration-template-subnet-outside-its-vpc-rejected"
GROUP = "environment-network"
SERVICES = ["ec2", "elasticbeanstalk"]

_VPC_NS = "aws:ec2:vpc"


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call):
    """``(code, message)`` of the refused call; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted: {answer!r}")


def _network_value(eb, app, template, option):
    settings = eb.describe_configuration_settings(ApplicationName=app, TemplateName=template)
    return [
        o.get("Value")
        for o in settings["ConfigurationSettings"][0]["OptionSettings"]
        if o["Namespace"] == _VPC_NS and o["OptionName"] == option
    ]


@tags(
    "axis:rejection",
    "cap:c4",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """A configuration template whose instance subnet belongs to another VPC than its VPCId is
    refused after Elastic Beanstalk reads the subnet from EC2, naming the Subnets option; the same
    template with a subnet of that VPC is accepted and stored.

    Reference: https://docs.aws.amazon.com/elasticbeanstalk/latest/dg/command-options-general.html
    """
    eb = ctx.client("elasticbeanstalk")
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-ebnet-")
    labels = [{"Key": "sim2real", "Value": CHECK}]

    networks = {}
    for label, block in (("home", "10.61"), ("away", "10.62")):
        vpc = ec2.create_vpc(
            CidrBlock=f"{block}.0.0/16",
            TagSpecifications=[{"ResourceType": "vpc", "Tags": labels}],
        )["Vpc"]["VpcId"]
        ctx.on_cleanup(_teardown(lambda v=vpc: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
        subnet = ec2.create_subnet(
            VpcId=vpc,
            CidrBlock=f"{block}.4.0/24",
            TagSpecifications=[{"ResourceType": "subnet", "Tags": labels}],
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(_teardown(
            lambda s=subnet: ec2.delete_subnet(SubnetId=s), "InvalidSubnetID.NotFound"
        ))
        networks[label] = (vpc, subnet)
    home_vpc, home_subnet = networks["home"]
    away_vpc, away_subnet = networks["away"]
    owners = {
        s["SubnetId"]: s["VpcId"]
        for s in ec2.describe_subnets(SubnetIds=[home_subnet, away_subnet])["Subnets"]
    }
    assert owners == {home_subnet: home_vpc, away_subnet: away_vpc}, (
        f"EC2 places the two subnets as {owners!r}"
    )

    platforms = [
        s for s in eb.list_available_solution_stacks()["SolutionStacks"]
        if s.startswith("64bit Amazon Linux 2023") and "running Python" in s
    ]
    assert platforms, "no Amazon Linux 2023 Python platform is offered"
    eb.create_application(ApplicationName=name, Tags=labels)
    ctx.on_cleanup(_teardown(
        lambda: eb.delete_application(ApplicationName=name, TerminateEnvByForce=True)
    ))

    def save(template, subnet):
        return eb.create_configuration_template(
            ApplicationName=name,
            TemplateName=template,
            SolutionStackName=platforms[0],
            OptionSettings=[
                {"Namespace": _VPC_NS, "OptionName": "VPCId", "Value": home_vpc},
                {"Namespace": _VPC_NS, "OptionName": "Subnets", "Value": subnet},
                {"Namespace": _VPC_NS, "OptionName": "ELBSubnets", "Value": home_subnet},
            ],
        )

    control = save("inside", home_subnet)
    assert control["TemplateName"] == "inside", f"the control template came back {control!r}"
    kept = _network_value(eb, name, "inside", "Subnets")
    assert kept == [home_subnet], f"the control template stores Subnets {kept!r}"

    refused = _refusal(lambda: save("outside", away_subnet))
    assert refused == (
        "ConfigurationValidationException",
        f"Configuration validation exception: Invalid option value: '[\"{away_subnet}\"]' "
        f"(Namespace: '{_VPC_NS}', OptionName: 'Subnets'): The subnet '{away_subnet}' is not in "
        f"VPC '{home_vpc}'.",
    ), f"a subnet of another VPC was answered {refused!r}"

    missing = _refusal(
        lambda: eb.describe_configuration_settings(ApplicationName=name, TemplateName="outside")
    )
    assert missing == (
        "InvalidParameterValue",
        f"No Configuration Template named '{name}/outside' found.",
    ), f"the refused template reads back as {missing!r}"

    repaired = save("outside", home_subnet)
    assert repaired["TemplateName"] == "outside", f"the repaired template came back {repaired!r}"
    stored = _network_value(eb, name, "outside", "Subnets")
    assert stored == [home_subnet], f"the repaired template stores Subnets {stored!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
