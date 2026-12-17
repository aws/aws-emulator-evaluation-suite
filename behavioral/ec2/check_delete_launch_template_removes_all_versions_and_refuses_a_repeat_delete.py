"""delete-launch-template-removes-all-versions-and-refuses-a-repeat-delete."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-launch-template-removes-all-versions-and-refuses-a-repeat-delete"
GROUP = "lifecycle"
SERVICES = ["ec2"]

_TEMPLATE_ID = r"lt-[0-9a-f]{17}"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple:
    """The (code, message) ``fn`` is refused with; a call that succeeds raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {answer!r}")


def _make_template(ec2, ctx, name: str) -> str:
    made = ec2.create_launch_template(
        LaunchTemplateName=name,
        VersionDescription="first",
        LaunchTemplateData={"InstanceType": "t3.micro"},
        TagSpecifications=[{
            "ResourceType": "launch-template",
            "Tags": [{"Key": "sim2real", "Value": CHECK}],
        }],
    )["LaunchTemplate"]
    template_id = made["LaunchTemplateId"]
    ctx.on_cleanup(_teardown(
        lambda tid=template_id: ec2.delete_launch_template(LaunchTemplateId=tid),
        "InvalidLaunchTemplateId.NotFound",
    ))
    assert re.fullmatch(_TEMPLATE_ID, template_id), f"launch template id {template_id!r} is off its form"
    assert made["LaunchTemplateName"] == name, f"create echoed name {made['LaunchTemplateName']!r}"
    return template_id


def _by_name(ec2, name: str) -> list:
    """The (id, name) pairs DescribeLaunchTemplates answers for a lookup by ``name``."""
    found = ec2.describe_launch_templates(LaunchTemplateNames=[name])["LaunchTemplates"]
    return [(t["LaunchTemplateId"], t["LaunchTemplateName"]) for t in found]


def _until_name_refused(ec2, name: str, budget_s: float) -> tuple:
    """Poll DescribeLaunchTemplates by name until it refuses the name; raise when it never does."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            seen = ec2.describe_launch_templates(LaunchTemplateNames=[name])["LaunchTemplates"]
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
        if time.monotonic() > deadline:
            raise AssertionError(f"the deleted template still describes after {budget_s}s: {seen!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Deleting a launch template removes it with every version, and deleting it again by name is
    refused with InvalidLaunchTemplateName.NotFoundException while the freed name can be reused.
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-ltdel-")

    template_id = _make_template(ec2, ctx, name)
    second = ec2.create_launch_template_version(
        LaunchTemplateId=template_id,
        VersionDescription="second",
        LaunchTemplateData={"InstanceType": "t3.small"},
    )["LaunchTemplateVersion"]
    assert second["VersionNumber"] == 2, f"the added version is numbered {second['VersionNumber']!r}"
    before = ec2.describe_launch_template_versions(LaunchTemplateId=template_id)["LaunchTemplateVersions"]
    numbers = sorted(v["VersionNumber"] for v in before)
    assert numbers == [1, 2], f"before the delete the template holds versions {numbers!r}"
    live = _by_name(ec2, name)
    assert live == [(template_id, name)], (
        f"describing the live template by name answered {len(live)} template(s), "
        f"own id and name {[pair == (template_id, name) for pair in live]!r}"
    )

    gone = ec2.delete_launch_template(LaunchTemplateName=name)["LaunchTemplate"]
    assert (gone["LaunchTemplateId"], gone["LaunchTemplateName"]) == (template_id, name), (
        f"the delete answered id shape {bool(re.fullmatch(_TEMPLATE_ID, gone['LaunchTemplateId']))} "
        f"and name {gone['LaunchTemplateName']!r}, not the template it deleted"
    )

    name_missing = f"The specified launch template, with template name {name}, does not exist."
    describe_missing = "At least one of the launch templates specified in the request does not exist."
    id_missing = f"The specified launch template, with template ID {template_id}, does not exist."
    left = ctx.time_left()
    left = 300.0 if left is None else left
    described = _until_name_refused(ec2, name, max(10.0, min(120.0, left - 60.0)))
    assert described == ("InvalidLaunchTemplateName.NotFoundException", describe_missing), (
        f"describing the deleted name answered {described!r}"
    )

    versions = _refused(lambda: ec2.describe_launch_template_versions(LaunchTemplateId=template_id))
    assert versions == ("InvalidLaunchTemplateId.NotFound", id_missing), (
        f"listing the versions of the deleted template answered {versions!r}"
    )

    again = _refused(lambda: ec2.delete_launch_template(LaunchTemplateName=name))
    assert again == ("InvalidLaunchTemplateName.NotFoundException", name_missing), (
        f"deleting the same name a second time answered {again!r}"
    )

    by_id = _refused(lambda: ec2.delete_launch_template(LaunchTemplateId=template_id))
    assert by_id == ("InvalidLaunchTemplateId.NotFound", id_missing), (
        f"deleting the deleted template by its id answered {by_id!r}"
    )

    reborn = _make_template(ec2, ctx, name)
    assert reborn != template_id, "the recreated template reused the deleted template's id"
    named = _by_name(ec2, name)
    assert named == [(reborn, name)], (
        f"describing the reused name answered {len(named)} template(s), "
        f"recreated id and name {[pair == (reborn, name) for pair in named]!r}"
    )
    fresh = ec2.describe_launch_template_versions(LaunchTemplateId=reborn)["LaunchTemplateVersions"]
    fresh_numbers = [v["VersionNumber"] for v in fresh]
    assert fresh_numbers == [1], f"the recreated template starts with versions {fresh_numbers!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
