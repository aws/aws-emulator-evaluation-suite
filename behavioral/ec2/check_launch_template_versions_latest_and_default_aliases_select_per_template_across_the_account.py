"""launch-template-versions-latest-and-default-aliases-select-per-template-across-the-account."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "launch-template-versions-latest-and-default-aliases-select-per-template-across-the-account"
GROUP = "launch-templates"
SERVICES = ["ec2"]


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


def _own_versions(ec2, aliases, template_ids):
    """(template, version, is-default, instance type) of the given templates' rows in one
    account-wide alias read."""
    pages = ec2.get_paginator("describe_launch_template_versions").paginate(Versions=aliases)
    rows = [
        (template_ids.index(v["LaunchTemplateId"]), v["VersionNumber"], v["DefaultVersion"],
         v["LaunchTemplateData"].get("InstanceType"))
        for page in pages
        for v in page["LaunchTemplateVersions"]
        if v["LaunchTemplateId"] in template_ids
    ]
    return sorted(set(rows))


def _made_template(ec2, ctx, name, instance_type, marker):
    """Create a one-version template, register its delete, and return its shape-checked id."""
    template_id = ec2.create_launch_template(
        LaunchTemplateName=name,
        LaunchTemplateData={"InstanceType": instance_type},
        TagSpecifications=marker,
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(_teardown(
        lambda: ec2.delete_launch_template(LaunchTemplateId=template_id),
        "InvalidLaunchTemplateId.NotFound",
    ))
    assert re.fullmatch(r"lt-[0-9a-f]{17}", template_id), (
        f"CreateLaunchTemplate returned an id of length {len(template_id)} not shaped lt-<17 hex>"
    )
    return template_id


def _until(read, want, what, *, budget_s=90.0):
    """Poll ``read()`` until it equals ``want``; raise quoting the last answer otherwise."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: expected {want!r}, last read {got!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Without a template id or name, $Latest and $Default select each of two templates' own latest
    and default version in one read, and moving one template's default moves only its selection.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/manage-launch-template-versions.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-ltv-alias-")
    marker = [{"ResourceType": "launch-template", "Tags": [{"Key": "sim2real", "Value": CHECK}]}]

    first = _made_template(ec2, ctx, f"{name}-a", "t3.micro", marker)
    other = _made_template(ec2, ctx, f"{name}-b", "t3.nano", marker)
    both = [first, other]
    second = ec2.create_launch_template_version(
        LaunchTemplateId=first, SourceVersion="1",
        LaunchTemplateData={"InstanceType": "t3.small"},
    )["LaunchTemplateVersion"]
    assert second["VersionNumber"] == 2, f"the second version is numbered {second['VersionNumber']!r}"

    _until(lambda: _own_versions(ec2, ["$Latest"], both),
           [(0, 2, False, "t3.small"), (1, 1, True, "t3.nano")],
           "an account-wide $Latest read of both templates")
    _until(lambda: _own_versions(ec2, ["$Default"], both),
           [(0, 1, True, "t3.micro"), (1, 1, True, "t3.nano")],
           "an account-wide $Default read of both templates")
    _until(lambda: _own_versions(ec2, ["$Latest", "$Default"], both),
           [(0, 1, True, "t3.micro"), (0, 2, False, "t3.small"), (1, 1, True, "t3.nano")],
           "an account-wide $Latest and $Default read of both templates")

    ec2.modify_launch_template(LaunchTemplateId=first, DefaultVersion="2")
    _until(lambda: _own_versions(ec2, ["$Default"], both),
           [(0, 2, True, "t3.small"), (1, 1, True, "t3.nano")],
           "an account-wide $Default read after the first template's default moved to version 2")
    _until(lambda: _own_versions(ec2, ["$Latest", "$Default"], both),
           [(0, 2, True, "t3.small"), (1, 1, True, "t3.nano")],
           "an account-wide $Latest and $Default read once each template's two aliases agree")

    listed = ec2.describe_launch_templates(LaunchTemplateIds=[first])["LaunchTemplates"]
    assert [(t["DefaultVersionNumber"], t["LatestVersionNumber"]) for t in listed] == [(2, 2)], (
        f"DescribeLaunchTemplates reports {listed!r}, expected default 2 and latest 2"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
