"""launch-template-ssm-alias-naming-an-absent-parameter-version-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "launch-template-ssm-alias-naming-an-absent-parameter-version-rejected"
GROUP = "validation"
SERVICES = ["ec2"]

_X86 = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
# What a parameter version reads as while its aws:ec2:image value is still being validated.
_NOT_YET = frozenset({"ParameterNotFound", "ParameterVersionNotFound"})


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


def _delete_parameter(ssm, name: str, *, clean_reads: int = 3, budget_s: float = 50.0) -> None:
    """Delete ``name`` until several reads in a row find it absent: an aws:ec2:image value still
    being validated can land after a delete. Raises if it keeps coming back."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while True:
        try:
            ssm.delete_parameter(Name=name)
            absent = 0
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ParameterNotFound":
                raise
            absent += 1
        if absent >= clean_reads:
            return
        if time.monotonic() >= deadline:
            raise AssertionError(f"parameter still reappearing {budget_s}s into its delete")
        time.sleep(2.0)


def _refused_create(ctx, ec2, **request) -> tuple[str, str]:
    """``(code, message)`` CreateLaunchTemplate is refused with; a success is torn down and raises."""
    try:
        made = ec2.create_launch_template(**request)["LaunchTemplate"]
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    made_id = made["LaunchTemplateId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(LaunchTemplateId=made_id),
                             "InvalidLaunchTemplateId.NotFound"))
    raise AssertionError(f"expected a refusal, but the template was created: {made!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateLaunchTemplate refuses an ImageId of resolve:ssm:<name>:<version> when the parameter
    has no such version, creating nothing, while the same alias at an existing version is accepted.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/create-launch-template.html
    """
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    left = ctx.time_left()
    budget = 120.0 if left is None else max(10.0, min(120.0, left / 4))

    ami = ssm.get_parameter(Name=_X86)["Parameter"]["Value"]
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", ami), f"public AMI parameter held {ami!r}"
    name = ctx.unique_name("sim2real-ltssmabs-")
    put = ssm.put_parameter(
        Name=name, Value=ami, Type="String", DataType="aws:ec2:image",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _delete_parameter(ssm, name))
    assert put["Version"] == 1, f"PutParameter answered version {put['Version']!r}"
    _wait_readable(ssm, f"{name}:1", ami, budget)

    refused_name = ctx.unique_name("sim2real-ltssmabs-no-")
    absent = f"resolve:ssm:{name}:2"
    code, message = _refused_create(
        ctx, ec2,
        LaunchTemplateName=refused_name,
        LaunchTemplateData={"ImageId": absent, "InstanceType": "t3.micro"},
        TagSpecifications=[{"ResourceType": "launch-template",
                            "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )
    expected = ("SsmInvalidParameter", f"The following aliases are invalid: {name}:2")
    assert (code, message) == expected, f"refusal was {(code, message)!r}, expected {expected!r}"

    gone = _refusal(lambda: ec2.describe_launch_templates(LaunchTemplateNames=[refused_name]))
    assert gone == (
        "InvalidLaunchTemplateName.NotFoundException",
        "At least one of the launch templates specified in the request does not exist.",
    ), f"the refused template reads as {gone!r}"

    # The legal neighbour: the same alias at the version the parameter has is accepted.
    control_id = _create(ctx, ec2, ctx.unique_name("sim2real-ltssmabs-ok-"), f"resolve:ssm:{name}:1")
    assert _resolved(ec2, control_id) == ami, "version 1 alias did not resolve to the parameter's AMI"

    # Restore: once the parameter has a version 2, the identical request is accepted.
    put2 = ssm.put_parameter(Name=name, Value=ami, Type="String", DataType="aws:ec2:image",
                             Overwrite=True)
    assert put2["Version"] == 2, f"the overwrite answered version {put2['Version']!r}"
    _wait_readable(ssm, f"{name}:2", ami, budget)
    retried_id = _create(ctx, ec2, refused_name, absent)
    resolved = _resolved(ec2, retried_id)
    assert resolved == ami, f"the version 2 alias resolved to {resolved!r}, expected {ami!r}"
    listed = ec2.describe_launch_templates(LaunchTemplateNames=[refused_name])["LaunchTemplates"]
    assert [t["LaunchTemplateId"] for t in listed] == [retried_id], (
        f"{refused_name!r} lists as {[t['LaunchTemplateId'] for t in listed]!r}"
    )


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises, naming the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {answer!r}")


def _create(ctx, ec2, template_name: str, image_alias: str) -> str:
    """Create a tagged launch template with ``image_alias``; its delete is registered at once."""
    made = ec2.create_launch_template(
        LaunchTemplateName=template_name,
        LaunchTemplateData={"ImageId": image_alias, "InstanceType": "t3.micro"},
        TagSpecifications=[{"ResourceType": "launch-template",
                            "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )["LaunchTemplate"]
    made_id = made["LaunchTemplateId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(LaunchTemplateId=made_id),
                             "InvalidLaunchTemplateId.NotFound"))
    assert re.fullmatch(r"lt-[0-9a-f]{17}", made_id), f"launch template id {made_id!r}"
    return made_id


def _resolved(ec2, template_id: str) -> str:
    """The ImageId version 1 of the template resolves its alias to."""
    versions = ec2.describe_launch_template_versions(
        LaunchTemplateId=template_id, Versions=["1"], ResolveAlias=True
    )["LaunchTemplateVersions"]
    assert len(versions) == 1, f"version 1 described as {versions!r}"
    return versions[0]["LaunchTemplateData"].get("ImageId")


def _wait_readable(ssm, selector: str, value: str, budget: float) -> None:
    """Read ``selector`` until it holds ``value``: aws:ec2:image values validate asynchronously."""
    deadline = time.monotonic() + budget
    while True:
        try:
            if ssm.get_parameter(Name=selector)["Parameter"]["Value"] == value:
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _NOT_YET:
                raise
        if time.monotonic() >= deadline:
            raise AssertionError(f"parameter {selector!r} not readable within {budget}s")
        time.sleep(2.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
