"""launch-template-version-with-type-and-requirements-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "launch-template-version-with-type-and-requirements-rejected"
GROUP = "launch-template-versions"
SERVICES = ["ec2"]

_REQUIREMENTS = {"VCpuCount": {"Min": 2, "Max": 4}, "MemoryMiB": {"Min": 1024}}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on anything but the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """``(code, message)`` of the refusal ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the request to be refused, but it succeeded: {result!r}")


def _versions(ec2, lt_id: str) -> dict:
    pages = ec2.get_paginator("describe_launch_template_versions").paginate(
        LaunchTemplateId=lt_id)
    return {v["VersionNumber"]: v["LaunchTemplateData"]
            for page in pages for v in page["LaunchTemplateVersions"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A launch template version naming both InstanceType and InstanceRequirements is refused and
    mints no version, while either one alone is accepted as the next version.
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-behav-ltreq-")
    created = ec2.create_launch_template(
        LaunchTemplateName=name, LaunchTemplateData={"Monitoring": {"Enabled": False}},
        TagSpecifications=[{"ResourceType": "launch-template",
                            "Tags": [{"Key": "sim2real", "Value": name}]}],
    )["LaunchTemplate"]
    lt_id = created["LaunchTemplateId"]
    assert re.fullmatch(r"lt-[0-9a-f]{8,17}", lt_id), f"launch template id {lt_id!r}"
    ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(LaunchTemplateId=lt_id),
                             "InvalidLaunchTemplateId.NotFound"))

    by_type = ec2.create_launch_template_version(
        LaunchTemplateId=lt_id, LaunchTemplateData={"InstanceType": "t3.micro"},
    )["LaunchTemplateVersion"]["VersionNumber"]
    assert by_type == 2, f"the instance-type version was numbered {by_type!r}, expected 2"

    both = {"InstanceType": "t3.micro", "InstanceRequirements": _REQUIREMENTS}
    got = _refusal(lambda: ec2.create_launch_template_version(
        LaunchTemplateId=lt_id, LaunchTemplateData=both))
    assert got == ("InvalidParameterCombination",
                   "Either the instance type or the instance requirements can be specified in "
                   "the request, but not both."), f"both selectors in one request answered {got!r}"

    after = _versions(ec2, lt_id)
    assert sorted(after) == [1, 2], f"the refusal left versions {sorted(after)!r}, expected [1, 2]"

    by_requirements = ec2.create_launch_template_version(
        LaunchTemplateId=lt_id, LaunchTemplateData={"InstanceRequirements": _REQUIREMENTS},
    )["LaunchTemplateVersion"]["VersionNumber"]
    assert by_requirements == 3, (
        f"the requirements-only version was numbered {by_requirements!r}, expected 3")
    final = _versions(ec2, lt_id)
    assert (final.get(2), final.get(3)) == (
        {"InstanceType": "t3.micro"}, {"InstanceRequirements": _REQUIREMENTS}), (
        f"versions 2 and 3 hold {final.get(2)!r} and {final.get(3)!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
