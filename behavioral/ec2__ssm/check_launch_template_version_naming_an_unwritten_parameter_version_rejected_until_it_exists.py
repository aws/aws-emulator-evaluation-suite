"""launch-template-version-naming-an-unwritten-parameter-version-rejected-until-it-exists."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "launch-template-version-naming-an-unwritten-parameter-version-rejected-until-it-exists"
GROUP = "ssm-alias-resolution"
SERVICES = ["ec2", "ssm"]

_KERNEL_61 = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-6.1-x86_64"
_KERNEL_612 = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-6.12-x86_64"
_AMI_ID = re.compile(r"ami-[0-9a-f]{8,17}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _serving(ssm, name: str, version: int) -> dict:
    """Poll until Parameter Store serves ``version`` of the image parameter as its latest."""
    deadline = time.monotonic() + 180
    seen = None
    while True:
        try:
            seen = ssm.get_parameter(Name=name)["Parameter"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ParameterNotFound":
                raise
        if seen is not None and seen["Version"] == version:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"parameter version {version} was not served in 180 s; "
                                 f"last answer {seen!r}")
        time.sleep(1)


def _numbers(ec2, lt_id: str) -> list[int]:
    pages = ec2.get_paginator("describe_launch_template_versions").paginate(LaunchTemplateId=lt_id)
    return sorted(v["VersionNumber"] for p in pages for v in p["LaunchTemplateVersions"])


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A launch template version whose ImageId names a parameter version not yet written is refused
    SsmInvalidParameter and adds no version; once that version exists the same call succeeds.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/create-launch-template.html
    """
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    image_v1 = ssm.get_parameter(Name=_KERNEL_61)["Parameter"]["Value"]
    image_v2 = ssm.get_parameter(Name=_KERNEL_612)["Parameter"]["Value"]
    assert _AMI_ID.fullmatch(image_v1) and _AMI_ID.fullmatch(image_v2), (image_v1, image_v2)
    assert image_v1 != image_v2, f"both public parameters name {image_v1!r}"

    param = "/" + ctx.unique_name("sim2real-xsvc-ami-ref-")
    ssm.put_parameter(Name=param, Value=image_v1, Type="String", DataType="aws:ec2:image",
                      Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ssm.delete_parameter(Name=param), "ParameterNotFound"))
    _serving(ssm, param, 1)

    template = ctx.unique_name("sim2real-xsvc-lt-")
    lt_id = ec2.create_launch_template(
        LaunchTemplateName=template,
        LaunchTemplateData={"ImageId": f"resolve:ssm:{param}:1", "InstanceType": "t3.micro"},
        TagSpecifications=[{"ResourceType": "launch-template",
                            "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(LaunchTemplateId=lt_id),
                             "InvalidLaunchTemplateId.NotFound"))
    assert re.fullmatch(r"lt-[0-9a-f]{17}", lt_id), f"launch template id is {lt_id!r}"

    def add_v2_reference():
        return ec2.create_launch_template_version(
            LaunchTemplateId=lt_id,
            LaunchTemplateData={"ImageId": f"resolve:ssm:{param}:2", "InstanceType": "t3.micro"},
        )

    got = _refusal(add_v2_reference)
    assert got == ("SsmInvalidParameter", f"The following aliases are invalid: {param}:2"), (
        f"naming parameter version 2 before it exists answered {got!r}"
    )
    after_refusal = _numbers(ec2, lt_id)
    assert after_refusal == [1], f"the refused call left versions {after_refusal!r}, expected [1]"

    ssm.put_parameter(Name=param, Value=image_v2, Type="String", DataType="aws:ec2:image",
                      Overwrite=True)
    served = _serving(ssm, param, 2)
    assert served["Value"] == image_v2, f"version 2 serves {served['Value']!r}, not {image_v2!r}"

    accepted = add_v2_reference()["LaunchTemplateVersion"]
    assert accepted["VersionNumber"] == 2, f"the accepted version is {accepted['VersionNumber']!r}"
    resolved = ec2.describe_launch_template_versions(
        LaunchTemplateId=lt_id, Versions=["2"], ResolveAlias=True,
    )["LaunchTemplateVersions"][0]["LaunchTemplateData"]["ImageId"]
    assert resolved == image_v2, f"the :2 alias resolves to {resolved!r}, expected {image_v2!r}"
    versions = _numbers(ec2, lt_id)
    assert versions == [1, 2], f"the template holds versions {versions!r}, expected [1, 2]"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
