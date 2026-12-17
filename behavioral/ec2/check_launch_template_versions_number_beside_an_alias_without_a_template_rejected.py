"""launch-template-versions-number-beside-an-alias-without-a-template-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "launch-template-versions-number-beside-an-alias-without-a-template-rejected"
GROUP = "launch-templates"
SERVICES = ["ec2"]

# The refusal names the CLI options, in typographic quotes, exactly as AWS words it.
_ALL_TEMPLATES_ONLY = (
    "To describe the launch template data for all your launch templates, for ‘--versions’ "
    "specify ‘$Latest’, ‘$Default’, or both, and omit ‘--launch-template-id’, "
    "‘--launch-template-name’, and version numbers. To describe the launch template data for a "
    "specific launch template, specify ‘--launch-template-id’ or ‘--launch-template-name’, and "
    "for ‘--versions’ specify one or more of the following values: ‘$Latest’, ‘$Default’, or one "
    "or more version numbers."
)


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


def _refusal(call):
    """(code, message) of the ClientError ``call()`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was expected to be refused, but it returned {answer!r}")


def _numbers(rows, template_id):
    return sorted({v["VersionNumber"] for v in rows if v["LaunchTemplateId"] == template_id})


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A version number beside $Latest is refused when no template is named, while the same versions
    for a named template, and $Latest alone across the account, are answered.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/manage-launch-template-versions.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-ltv-mixed-")
    marker = [{"ResourceType": "launch-template", "Tags": [{"Key": "sim2real", "Value": CHECK}]}]

    template_id = ec2.create_launch_template(
        LaunchTemplateName=name,
        LaunchTemplateData={"InstanceType": "t3.micro"},
        TagSpecifications=marker,
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(_teardown(
        lambda: ec2.delete_launch_template(LaunchTemplateId=template_id),
        "InvalidLaunchTemplateId.NotFound",
    ))
    assert re.fullmatch(r"lt-[0-9a-f]{17}", template_id), (
        f"CreateLaunchTemplate returned an id of length {len(template_id)} not shaped lt-<17 hex>"
    )
    ec2.create_launch_template_version(
        LaunchTemplateId=template_id, SourceVersion="1",
        LaunchTemplateData={"InstanceType": "t3.small"},
    )

    named = ec2.describe_launch_template_versions(
        LaunchTemplateId=template_id, Versions=["$Latest", "1"]
    )["LaunchTemplateVersions"]
    assert _numbers(named, template_id) == [1, 2], (
        f"$Latest and 1 for the named template selected versions {_numbers(named, template_id)!r}"
    )

    code, message = _refusal(
        lambda: ec2.describe_launch_template_versions(Versions=["$Latest", "1"])
    )
    assert (code, message) == ("InvalidParameterValue", _ALL_TEMPLATES_ONLY), (
        f"a version number beside $Latest with no template was refused as {code!r}: {message!r}"
    )

    deadline = time.monotonic() + 90.0
    while True:
        pages = ec2.get_paginator("describe_launch_template_versions").paginate(Versions=["$Latest"])
        latest = _numbers([v for page in pages for v in page["LaunchTemplateVersions"]], template_id)
        if latest == [2]:
            break
        assert time.monotonic() < deadline, (
            f"an account-wide $Latest read selected versions {latest!r} of the template, expected [2]"
        )
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
