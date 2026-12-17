"""launch-template-image-from-a-text-typed-parameter-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "launch-template-image-from-a-text-typed-parameter-rejected"
GROUP = "ssm-image-reference"
SERVICES = ["ec2", "ssm"]

_PUBLIC_AMI = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"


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


def _until(read, *, budget_s: float, what: str):
    """Poll ``read()`` until it returns something truthy, raising after ``budget_s``."""
    deadline = time.monotonic() + budget_s
    delay = 1.0
    while True:
        value = read()
        if value:
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s")
        time.sleep(delay)
        delay = min(delay * 1.5, 5.0)


def _error(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` raises; an unexpected success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it returned {result!r}")


def _parameter_value(ssm, name: str):
    try:
        return ssm.get_parameter(Name=name)["Parameter"]["Value"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ParameterNotFound":
            return None
        raise


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A launch template whose image is a same-account String parameter of data type text is
    refused and not created; the same AMI in an aws:ec2:image parameter is accepted and resolves.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/create-launch-template.html
    """
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    ami = ssm.get_parameter(Name=_PUBLIC_AMI)["Parameter"]["Value"]
    assert ami.startswith("ami-"), f"the public Amazon Linux parameter held {ami!r}"

    base = ctx.unique_name("sim2real-xsvc-ltimg-")
    text_param = f"/{base}/text"
    image_param = f"/{base}/image"

    ssm.put_parameter(Name=text_param, Type="String", DataType="text", Value=ami, Tags=tag)
    ctx.on_cleanup(_teardown(lambda: ssm.delete_parameter(Name=text_param), "ParameterNotFound"))
    ssm.put_parameter(Name=image_param, Type="String", DataType="aws:ec2:image", Value=ami,
                      Tags=tag)
    ctx.on_cleanup(_teardown(lambda: ssm.delete_parameter(Name=image_param), "ParameterNotFound"))
    _until(lambda: _parameter_value(ssm, image_param) == ami, budget_s=120,
           what="the aws:ec2:image parameter becoming readable")

    refused_name = ctx.unique_name("sim2real-xsvc-lttext-")
    got = _error(lambda: ec2.create_launch_template(
        LaunchTemplateName=refused_name,
        LaunchTemplateData={"ImageId": f"resolve:ssm:{text_param}", "InstanceType": "t3.micro"},
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": tag}],
    ))
    # A template the service wrongly accepted is still deleted.
    ctx.on_cleanup(_teardown(
        lambda: ec2.delete_launch_template(LaunchTemplateName=refused_name),
        "InvalidLaunchTemplateName.NotFoundException",
    ))
    assert got == (
        "SsmInvalidParameter",
        "Unsupported data type. The following parameter data types are supported: aws:ec2:image",
    ), f"a text-typed image parameter gave {got!r}"

    accepted_name = ctx.unique_name("sim2real-xsvc-ltimage-")
    created = ec2.create_launch_template(
        LaunchTemplateName=accepted_name,
        LaunchTemplateData={"ImageId": f"resolve:ssm:{image_param}", "InstanceType": "t3.micro"},
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": tag}],
    )["LaunchTemplate"]
    ctx.on_cleanup(_teardown(
        lambda i=created["LaunchTemplateId"]: ec2.delete_launch_template(LaunchTemplateId=i),
        "InvalidLaunchTemplateId.NotFound",
    ))
    assert re.fullmatch(r"lt-[0-9a-f]{17}", created["LaunchTemplateId"]), (
        f"launch template id {created['LaunchTemplateId']!r} is not lt- and 17 hex digits"
    )
    assert created["LaunchTemplateName"] == accepted_name, (
        f"the template was created as {created['LaunchTemplateName']!r}, not {accepted_name!r}"
    )

    versions = ec2.describe_launch_template_versions(
        LaunchTemplateId=created["LaunchTemplateId"], Versions=["$Default"], ResolveAlias=True
    )["LaunchTemplateVersions"]
    resolved = [v["LaunchTemplateData"].get("ImageId") for v in versions]
    assert resolved == [ami], f"the aws:ec2:image reference resolved to {resolved!r}"

    absent = _error(lambda: ec2.describe_launch_templates(LaunchTemplateNames=[refused_name]))
    assert absent == (
        "InvalidLaunchTemplateName.NotFoundException",
        "At least one of the launch templates specified in the request does not exist.",
    ), f"reading the refused template by name gave {absent!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
