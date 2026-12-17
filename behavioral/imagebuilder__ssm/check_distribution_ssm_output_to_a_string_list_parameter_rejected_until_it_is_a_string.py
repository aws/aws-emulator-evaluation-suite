"""distribution-ssm-output-to-a-string-list-parameter-rejected-until-it-is-a-string."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "distribution-ssm-output-to-a-string-list-parameter-rejected-until-it-is-a-string"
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
    """At create time, an SSM output naming an existing StringList parameter is refused and stores
    nothing; once SSM overwrites it as a String, the same request is accepted and leaves the
    parameter's value and version unchanged. No build writes the parameter.

    Reference: https://docs.aws.amazon.com/imagebuilder/latest/userguide/cr-upd-ami-distribution-settings.html
    """
    ib, ssm = ctx.client("imagebuilder"), ctx.client("ssm")
    param = ctx.unique_name("/sim2real-xsvc/ami-out-")
    ssm.put_parameter(Name=param, Value="first,second", Type="StringList",
                      Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ssm.delete_parameter(Name=param), "ParameterNotFound"))

    name = ctx.unique_name("sim2real-xsvc-ssmout-")
    distributions = [{
        "region": ctx.region,
        "amiDistributionConfiguration": {"name": "ssm-out {{ imagebuilder:buildDate }}"},
        "ssmParameterConfigurations": [{"parameterName": param, "dataType": "text"}],
    }]

    def create():
        arn = ib.create_distribution_configuration(
            name=name, distributions=distributions, clientToken=ctx.unique_name("tok-"),
            tags={"sim2real": CHECK})["distributionConfigurationArn"]
        ctx.on_cleanup(_teardown(
            lambda a=arn: ib.delete_distribution_configuration(distributionConfigurationArn=a),
            "ResourceNotFoundException"))
        shape = (rf"arn:aws[a-z-]*:imagebuilder:{re.escape(ctx.region)}:{ctx.account}"
                 rf":distribution-configuration/{re.escape(name.lower())}")
        assert re.fullmatch(shape, arn), f"the created configuration has ARN {arn!r}"
        return arn

    got = _refused(create)
    assert got == ("InvalidParameterValueException", (
        "The value supplied for parameter 'distributions[0].ssmParameterConfigurations[0]"
        f".parameterName' is not valid. Parameter '{param}' exists but is not of type String.")), (
        f"a StringList output parameter was refused with {got!r}")
    stored = _configs_named(ib, name)
    assert stored == [], f"the refused request still stored {len(stored)} configuration(s)"

    ssm.put_parameter(Name=param, Value="placeholder", Type="String", DataType="text",
                      Overwrite=True)
    before = ssm.get_parameter(Name=param)["Parameter"]
    assert (before["Type"], before["DataType"]) == ("String", "text"), (
        f"the overwritten parameter reads as {before['Type']!r}/{before['DataType']!r}")

    arn = create()
    held = ib.get_distribution_configuration(
        distributionConfigurationArn=arn)["distributionConfiguration"]["distributions"]
    outputs = held[0]["ssmParameterConfigurations"]
    assert outputs == [{"parameterName": param, "dataType": "text"}], (
        f"the accepted configuration stores SSM outputs {outputs!r}")

    after = ssm.get_parameter(Name=param)["Parameter"]
    assert (after["Value"], after["Version"]) == (before["Value"], before["Version"]), (
        f"accepting the configuration changed the parameter: value {after['Value']!r} version"
        f" {after['Version']!r}, expected {before['Value']!r} version {before['Version']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
