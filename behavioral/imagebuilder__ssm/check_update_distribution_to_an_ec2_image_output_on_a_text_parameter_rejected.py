"""update-distribution-to-an-ec2-image-output-on-a-text-parameter-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-distribution-to-an-ec2-image-output-on-a-text-parameter-rejected"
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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Updating a distribution so its SSM output declares aws:ec2:image on an existing text parameter
    is refused and the stored outputs are unchanged; the same update keeping text, with a new
    description, is applied. Only update-time validation is graded; nothing is distributed.

    Reference: https://docs.aws.amazon.com/imagebuilder/latest/userguide/cr-upd-ami-distribution-settings.html
    """
    ib, ssm = ctx.client("imagebuilder"), ctx.client("ssm")
    param = ctx.unique_name("/sim2real-xsvc/ami-text-")
    ssm.put_parameter(Name=param, Value="not-an-image-id", Type="String", DataType="text",
                      Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ssm.delete_parameter(Name=param), "ParameterNotFound"))

    def distributions(data_type: str) -> list:
        return [{
            "region": ctx.region,
            "amiDistributionConfiguration": {"name": "upd-out {{ imagebuilder:buildDate }}"},
            "ssmParameterConfigurations": [{"parameterName": param, "dataType": data_type}],
        }]

    name = ctx.unique_name("sim2real-xsvc-ssmupd-")
    arn = ib.create_distribution_configuration(
        name=name, description="first", distributions=distributions("text"), clientToken=ctx.unique_name("tok-"),
        tags={"sim2real": CHECK})["distributionConfigurationArn"]
    ctx.on_cleanup(_teardown(
        lambda: ib.delete_distribution_configuration(distributionConfigurationArn=arn),
        "ResourceNotFoundException"))
    shape = (rf"arn:aws[a-z-]*:imagebuilder:{re.escape(ctx.region)}:{ctx.account}"
             rf":distribution-configuration/{re.escape(name.lower())}")
    assert re.fullmatch(shape, arn), f"the created configuration has ARN {arn!r}"

    def held() -> tuple:
        cfg = ib.get_distribution_configuration(
            distributionConfigurationArn=arn)["distributionConfiguration"]
        return cfg.get("description"), cfg["distributions"][0]["ssmParameterConfigurations"]

    first = held()
    assert first == (
        "first", [{"parameterName": param, "dataType": "text"}]), (
        f"the created configuration stores {first!r}")

    got = _refused(lambda: ib.update_distribution_configuration(
        distributionConfigurationArn=arn, description="second",
        distributions=distributions("aws:ec2:image"),
        clientToken=ctx.unique_name("tok-")))
    assert got == ("InvalidParameterValueException", (
        "The value supplied for parameter 'distributions[0].ssmParameterConfigurations[0]"
        f".dataType' is not valid. Parameter '{param}' exists but is not of specified data-type"
        " aws:ec2:image.")), f"the mismatched data type was refused with {got!r}"
    kept = held()
    assert kept == (
        "first", [{"parameterName": param, "dataType": "text"}]), (
        f"the refused update still changed the stored distribution to {kept!r}")

    ib.update_distribution_configuration(
        distributionConfigurationArn=arn, description="second", distributions=distributions("text"),
        clientToken=ctx.unique_name("tok-"))
    applied = held()
    assert applied == (
        "second", [{"parameterName": param, "dataType": "text"}]), (
        f"the matching update stored {applied!r}")
    value = ssm.get_parameter(Name=param)["Parameter"]
    assert (value["Value"], value["DataType"]) == ("not-an-image-id", "text"), (
        f"the parameter changed under the configuration: {value['Value']!r}/{value['DataType']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
