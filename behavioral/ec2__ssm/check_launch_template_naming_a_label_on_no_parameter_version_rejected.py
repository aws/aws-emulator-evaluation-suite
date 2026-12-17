"""launch-template-naming-a-label-on-no-parameter-version-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "launch-template-naming-a-label-on-no-parameter-version-rejected"
GROUP = "ssm-image-reference"
SERVICES = ["ec2", "ssm"]

_SOURCE = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64"
_LABEL = "canary"


def _code_and_message(fn):
    """The refusal fn() raises as (code, message); raises AssertionError when fn() succeeds."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _safe_delete(fn, *missing):
    def go():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise
    return go


def _retry_until(fn, accept, purpose, window_s=90.0):
    limit = time.monotonic() + window_s
    while True:
        out = fn()
        if accept(out):
            return out
        if time.monotonic() > limit:
            raise AssertionError(f"gave up waiting for {purpose} after {window_s}s; saw {out!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A resolve:ssm ImageId whose label marks no version of the parameter is refused with
    SsmInvalidParameter and nothing is created; after the label is attached the same name works.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/create-launch-template.html
    """
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    image = ssm.get_parameter(Name=_SOURCE)["Parameter"]["Value"]
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", image), (
        f"the public parameter held {image!r}, not an AMI id")

    param = ctx.unique_name("sim2real-xsvc-canary-ami-")
    ssm.put_parameter(Name=param, Value=image, Type="String", DataType="aws:ec2:image",
                      Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_safe_delete(lambda: ssm.delete_parameter(Name=param), "ParameterNotFound"))

    def history_labels():
        try:
            rows = ssm.get_parameter_history(Name=param)["Parameters"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ParameterNotFound":
                return None
            raise
        return {r["Version"]: sorted(r.get("Labels", [])) for r in rows}

    _retry_until(history_labels, lambda h: h == {1: []}, "one unlabelled version")

    def make(name):
        lt = ec2.create_launch_template(
            LaunchTemplateName=name,
            LaunchTemplateData={"ImageId": f"resolve:ssm:{param}:{_LABEL}", "InstanceType": "t4g.micro"},
            TagSpecifications=[{"ResourceType": "launch-template",
                                "Tags": [{"Key": "sim2real", "Value": CHECK}]}])["LaunchTemplate"]
        ctx.on_cleanup(_safe_delete(lambda: ec2.delete_launch_template(LaunchTemplateName=name),
                                    "InvalidLaunchTemplateName.NotFoundException"))
        return lt

    control = ctx.unique_name("sim2real-xsvc-ltcan-ok-")
    lt = ec2.create_launch_template(
        LaunchTemplateName=control,
        LaunchTemplateData={"ImageId": f"resolve:ssm:{param}:1", "InstanceType": "t4g.micro"},
        TagSpecifications=[{"ResourceType": "launch-template",
                            "Tags": [{"Key": "sim2real", "Value": CHECK}]}])["LaunchTemplate"]
    ctx.on_cleanup(_safe_delete(lambda: ec2.delete_launch_template(LaunchTemplateName=control),
                                "InvalidLaunchTemplateName.NotFoundException"))
    assert lt["LaunchTemplateName"] == control, f"the version-number control created {lt!r}"

    target = ctx.unique_name("sim2real-xsvc-ltcan-")
    got = _code_and_message(lambda: make(target))
    assert got == ("SsmInvalidParameter", f"The following aliases are invalid: {param}:{_LABEL}"), (
        f"a label that marks no version answered {got!r}")
    listed = ec2.describe_launch_templates(
        Filters=[{"Name": "launch-template-name", "Values": [target]}])["LaunchTemplates"]
    assert listed == [], f"the refused request left {len(listed)} launch template(s) behind"

    labelled = ssm.label_parameter_version(Name=param, ParameterVersion=1, Labels=[_LABEL])
    assert labelled["InvalidLabels"] == [], f"attaching the label answered {labelled!r}"
    _retry_until(history_labels, lambda h: h == {1: [_LABEL]}, "the label on version 1")

    def attempt():
        # EC2's view of the label can trail Parameter Store's history by a moment.
        try:
            return make(target)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "SsmInvalidParameter":
                return None
            raise

    lt = _retry_until(attempt, lambda r: r is not None, "the labelled reference being accepted")
    assert lt["LaunchTemplateName"] == target, f"the labelled request created {lt!r}"
    image_id = ec2.describe_launch_template_versions(
        LaunchTemplateName=target, Versions=["$Latest"], ResolveAlias=True,
    )["LaunchTemplateVersions"][0]["LaunchTemplateData"]["ImageId"]
    assert image_id == image, f"the labelled reference resolved to {image_id!r}, expected {image!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
