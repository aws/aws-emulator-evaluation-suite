"""log-delete-on-terminate-non-boolean-in-vpc-template-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "log-delete-on-terminate-non-boolean-in-vpc-template-rejected"
GROUP = "configuration-validation"
SERVICES = ["ec2", "elasticbeanstalk"]

_LOGS = "aws:elasticbeanstalk:cloudwatch:logs"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises.

    Only the resource's own ``not_found`` codes mean it is gone.
    """

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(call):
    """The (code, message) a call is refused with; raises if the call succeeds."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call answered {result!r}")


def _values(eb, app, template, namespace, option):
    """Every value the saved template holds for one option."""
    saved = eb.describe_configuration_settings(ApplicationName=app, TemplateName=template)
    return [
        o.get("Value")
        for o in saved["ConfigurationSettings"][0]["OptionSettings"]
        if o["Namespace"] == namespace and o["OptionName"] == option
    ]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A template for an environment in the caller's VPC refuses a DeleteOnTerminate log option that
    is neither true nor false and saves nothing, saves the same template with true, and reads a
    template that leaves the option out as false.

    Reference: https://docs.aws.amazon.com/elasticbeanstalk/latest/dg/command-options-general.html
    """
    eb = ctx.client("elasticbeanstalk")
    ec2 = ctx.client("ec2")
    app = ctx.unique_name("sim2real-ebdot-")
    marks = [{"Key": "Name", "Value": app}, {"Key": "sim2real", "Value": CHECK}]

    vpc = ec2.create_vpc(
        CidrBlock="10.62.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": marks}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    first_zone = min(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[
                {"Name": "state", "Values": ["available"]},
                {"Name": "zone-type", "Values": ["availability-zone"]},
            ]
        )["AvailabilityZones"]
    )
    subnet = ec2.create_subnet(
        VpcId=vpc,
        CidrBlock="10.62.8.0/24",
        AvailabilityZone=first_zone,
        TagSpecifications=[{"ResourceType": "subnet", "Tags": marks}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound"))

    platforms = sorted(
        s
        for s in eb.list_available_solution_stacks()["SolutionStacks"]
        if s.startswith("64bit Amazon Linux 2023") and " running Python " in s
    )
    assert platforms, "the solution stack list holds no Amazon Linux 2023 Python platform"

    eb.create_application(ApplicationName=app, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(
        _teardown(lambda: eb.delete_application(ApplicationName=app), "InvalidParameterValue")
    )

    network = [
        {"Namespace": "aws:ec2:vpc", "OptionName": "VPCId", "Value": vpc},
        {"Namespace": "aws:ec2:vpc", "OptionName": "Subnets", "Value": subnet},
    ]

    def save(template, extra):
        return eb.create_configuration_template(
            ApplicationName=app,
            TemplateName=template,
            SolutionStackName=platforms[-1],
            OptionSettings=network + extra,
        )

    plain = save("plain", [])
    ctx.on_cleanup(
        _teardown(
            lambda: eb.delete_configuration_template(ApplicationName=app, TemplateName="plain"),
            "InvalidParameterValue",
        )
    )
    assert plain["TemplateName"] == "plain", f"the plain template came back as {plain!r}"
    defaulted = _values(eb, app, "plain", _LOGS, "DeleteOnTerminate")
    assert defaulted == ["false"], f"an unset DeleteOnTerminate reads {defaulted!r}, not ['false']"

    flag = {"Namespace": _LOGS, "OptionName": "DeleteOnTerminate"}
    bad = "maybe"
    got = _refused(lambda: save("flagged", [{**flag, "Value": bad}]))
    assert got == (
        "ConfigurationValidationException",
        f"Configuration validation exception: Invalid option value: '{bad}' (Namespace: "
        f"'{_LOGS}', OptionName: 'DeleteOnTerminate'): Not a Boolean: '{bad}'",
    ), f"a non-boolean DeleteOnTerminate was refused with {got!r}"
    missing = _refused(
        lambda: eb.describe_configuration_settings(ApplicationName=app, TemplateName="flagged")
    )
    assert missing == (
        "InvalidParameterValue",
        f"No Configuration Template named '{app}/flagged' found.",
    ), f"reading the refused template answered {missing!r}"

    accepted = save("flagged", [{**flag, "Value": "true"}])
    ctx.on_cleanup(
        _teardown(
            lambda: eb.delete_configuration_template(ApplicationName=app, TemplateName="flagged"),
            "InvalidParameterValue",
        )
    )
    assert accepted["TemplateName"] == "flagged", f"the control came back as {accepted!r}"
    kept = _values(eb, app, "flagged", _LOGS, "DeleteOnTerminate")
    assert kept == ["true"], f"the saved control holds DeleteOnTerminate {kept!r}"
    placed = _values(eb, app, "flagged", "aws:ec2:vpc", "VPCId")
    assert placed == [vpc], f"the saved control's VPCId is {placed!r}, not the caller's VPC"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
