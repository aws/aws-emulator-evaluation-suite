"""distribution-ssm-output-without-a-data-type-on-a-text-parameter-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "distribution-ssm-output-without-a-data-type-on-a-text-parameter-rejected"
GROUP = "ssm-output-parameter"
SERVICES = ["imagebuilder", "ssm"]


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the named not-found codes count as already deleted, anything else raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` meets; if AWS accepts the call, the check fails."""
    try:
        accepted = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but was accepted: {accepted!r}")


def _configs_named(ib, name: str) -> list[str]:
    """ARNs of the distribution configurations called ``name``, over every page."""
    arns: list[str] = []
    token = None
    while True:
        extra = {"nextToken": token} if token else {}
        page = ib.list_distribution_configurations(
            filters=[{"name": "name", "values": [name]}], **extra)
        arns += [c["arn"] for c in page["distributionConfigurationSummaryList"] if c["name"] == name]
        token = page.get("nextToken")
        if not token:
            return arns


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """At create time, an SSM output omitting dataType is checked as aws:ec2:image: an existing text
    parameter is refused and nothing stored, declaring text is accepted, and a missing parameter is
    accepted but not created. No build writes the parameter.

    Reference: https://docs.aws.amazon.com/imagebuilder/latest/userguide/cr-upd-ami-distribution-settings.html
    """
    ib, ssm = ctx.client("imagebuilder"), ctx.client("ssm")
    param = ctx.unique_name("/sim2real-xsvc/ami-dflt-")
    ssm.put_parameter(Name=param, Value="plain words", Type="String", DataType="text",
                      Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ssm.delete_parameter(Name=param), "ParameterNotFound"))

    def create(name: str, output: dict) -> str:
        arn = ib.create_distribution_configuration(
            name=name, clientToken=ctx.unique_name("tok-"), tags={"sim2real": CHECK},
            distributions=[{
                "region": ctx.region,
                "amiDistributionConfiguration": {"name": "dflt {{ imagebuilder:buildDate }}"},
                "ssmParameterConfigurations": [output],
            }])["distributionConfigurationArn"]
        ctx.on_cleanup(_teardown(
            lambda a=arn: ib.delete_distribution_configuration(distributionConfigurationArn=a),
            "ResourceNotFoundException"))
        shape = (rf"arn:aws[a-z-]*:imagebuilder:{re.escape(ctx.region)}:{ctx.account}"
                 rf":distribution-configuration/{re.escape(name.lower())}")
        assert re.fullmatch(shape, arn), f"the configuration {name!r} was created as {arn!r}"
        return arn

    refused_name = ctx.unique_name("sim2real-xsvc-ssmdflt-")
    got = _refused(lambda: create(refused_name, {"parameterName": param}))
    assert got == ("InvalidParameterValueException", (
        "The value supplied for parameter 'distributions[0].ssmParameterConfigurations[0]"
        f".dataType' is not valid. Parameter '{param}' exists but is not of specified data-type"
        " aws:ec2:image.")), f"an output with no dataType on a text parameter was refused with {got!r}"
    stored = _configs_named(ib, refused_name)
    assert stored == [], f"the refused request still stored {len(stored)} configuration(s)"

    text_arn = create(refused_name, {"parameterName": param, "dataType": "text"})
    assert _configs_named(ib, refused_name) == [text_arn], (
        "the configuration declaring text is not the one listed under its name")

    absent = ctx.unique_name("/sim2real-xsvc/ami-later-")
    # The parameter is only written when an image is distributed; register its delete regardless.
    ctx.on_cleanup(_teardown(lambda: ssm.delete_parameter(Name=absent), "ParameterNotFound"))
    later_arn = create(ctx.unique_name("sim2real-xsvc-ssmlater-"), {"parameterName": absent})
    outputs = ib.get_distribution_configuration(distributionConfigurationArn=later_arn)[
        "distributionConfiguration"]["distributions"][0]["ssmParameterConfigurations"]
    assert [o["parameterName"] for o in outputs] == [absent], (
        f"the configuration naming a future parameter stores outputs {outputs!r}")
    try:
        found = ssm.get_parameter(Name=absent)["Parameter"]
    except ClientError as exc:
        found = exc.response["Error"]["Code"]
    assert found == "ParameterNotFound", (
        f"creating the configuration wrote the output parameter: {found!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
