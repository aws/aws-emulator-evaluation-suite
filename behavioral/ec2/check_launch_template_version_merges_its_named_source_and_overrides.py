"""launch-template-version-merges-its-named-source-and-overrides."""
from __future__ import annotations

import base64
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "launch-template-version-merges-its-named-source-and-overrides"
GROUP = "launch-template-versions"
SERVICES = ["ec2"]

_FIRST = base64.b64encode(b"#!/bin/sh\necho first boot script\n").decode()
_SECOND = base64.b64encode(b"#!/bin/sh\necho second boot script\n").decode()
_REQUIREMENTS = {"VCpuCount": {"Min": 1, "Max": 2}, "MemoryMiB": {"Min": 512}}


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


def _stored(ec2, lt_id: str) -> dict:
    """Every version's LaunchTemplateData keyed by version number, read through the paginator."""
    pages = ec2.get_paginator("describe_launch_template_versions").paginate(
        LaunchTemplateId=lt_id)
    return {v["VersionNumber"]: v["LaunchTemplateData"]
            for page in pages for v in page["LaunchTemplateVersions"]}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A version built from SourceVersion holds that version's parameters (a number, $Latest or
    $Default) overlaid by the request's; without SourceVersion it holds only what the request names.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/manage-launch-template-versions.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-behav-ltsrc-")
    base = {"InstanceType": "t3.micro", "UserData": _FIRST, "Monitoring": {"Enabled": True}}
    created = ec2.create_launch_template(
        LaunchTemplateName=name, LaunchTemplateData=base,
        TagSpecifications=[{"ResourceType": "launch-template",
                            "Tags": [{"Key": "sim2real", "Value": name}]}],
    )["LaunchTemplate"]
    lt_id = created["LaunchTemplateId"]
    assert re.fullmatch(r"lt-[0-9a-f]{8,17}", lt_id), f"launch template id {lt_id!r}"
    ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(LaunchTemplateId=lt_id),
                             "InvalidLaunchTemplateId.NotFound"))

    def version(data: dict, source: str | None = None) -> int:
        extra = {} if source is None else {"SourceVersion": source}
        made = ec2.create_launch_template_version(
            LaunchTemplateId=lt_id, LaunchTemplateData=data, **extra)["LaunchTemplateVersion"]
        return made["VersionNumber"]

    # Expected data is composed here from what each request sent, never read back from AWS.
    expected = {1: dict(base)}
    v2 = version({"InstanceType": "t3.small"}, "1")
    expected[v2] = {**base, "InstanceType": "t3.small"}
    v3 = version({"UserData": _SECOND}, "1")
    expected[v3] = {**base, "UserData": _SECOND}
    v4 = version({"Monitoring": {"Enabled": False}}, "$Latest")
    expected[v4] = {**expected[v3], "Monitoring": {"Enabled": False}}
    v5 = version({"DisableApiTermination": True}, "$Default")
    expected[v5] = {**base, "DisableApiTermination": True}
    v6 = version({"InstanceType": "t3.nano"})
    expected[v6] = {"InstanceType": "t3.nano"}
    v7 = version({"InstanceRequirements": _REQUIREMENTS}, "1")
    expected[v7] = {**base, "InstanceRequirements": _REQUIREMENTS}

    assert [v2, v3, v4, v5, v6, v7] == [2, 3, 4, 5, 6, 7], (
        f"versions were numbered {[v2, v3, v4, v5, v6, v7]!r}, expected 2 through 7")
    stored = _stored(ec2, lt_id)
    assert sorted(stored) == sorted(expected), (
        f"the template lists versions {sorted(stored)!r}, expected {sorted(expected)!r}")
    for number in sorted(expected):
        assert stored[number] == expected[number], (
            f"version {number} holds {stored[number]!r}, expected {expected[number]!r}")

    default = ec2.describe_launch_templates(LaunchTemplateIds=[lt_id])["LaunchTemplates"][0]
    assert (default["DefaultVersionNumber"], default["LatestVersionNumber"]) == (1, v7), (
        f"default/latest are {default['DefaultVersionNumber']!r}/"
        f"{default['LatestVersionNumber']!r}, expected 1/{v7}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
