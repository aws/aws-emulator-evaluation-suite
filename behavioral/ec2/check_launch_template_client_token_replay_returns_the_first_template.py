"""launch-template-client-token-replay-returns-the-first-template."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "launch-template-client-token-replay-returns-the-first-template"
GROUP = "launch-template-idempotency"
SERVICES = ["ec2"]


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _templates_named(ec2, name):
    found = []
    for page in ec2.get_paginator("describe_launch_templates").paginate(
        Filters=[{"Name": "launch-template-name", "Values": [name]}]
    ):
        found.extend(page["LaunchTemplates"])
    return found


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """A CreateLaunchTemplate replayed with its client token and identical parameters returns the
    template the first call made and adds no template or version; a new token for that name is refused.
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-lt-idem-")
    token = ctx.unique_name("tok-")
    request = {
        "LaunchTemplateName": name,
        "ClientToken": token,
        "VersionDescription": "first",
        "LaunchTemplateData": {
            "InstanceType": "t3.micro",
            "MetadataOptions": {"HttpTokens": "required"},
        },
        "TagSpecifications": [{"ResourceType": "launch-template",
                               "Tags": [{"Key": "sim2real", "Value": name}]}],
    }

    first = ec2.create_launch_template(**request)["LaunchTemplate"]
    lt_id = first["LaunchTemplateId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(LaunchTemplateId=lt_id),
                             "InvalidLaunchTemplateId.NotFound"))
    assert re.fullmatch(r"lt-[0-9a-f]{8,17}", lt_id), (
        f"the create returned a template id of length {len(lt_id)} that is not lt- shaped"
    )
    assert first["LatestVersionNumber"] == 1, f"first create made version {first['LatestVersionNumber']!r}"

    second = ec2.create_launch_template(**request)["LaunchTemplate"]
    assert second["LaunchTemplateId"] == lt_id, (
        f"the replay returned a template id of length {len(second['LaunchTemplateId'])} "
        f"that differs from the first call's"
    )
    assert second["LaunchTemplateName"] == name, f"the replay named {second['LaunchTemplateName']!r}"
    assert second["LatestVersionNumber"] == 1, (
        f"the replay reports latest version {second['LatestVersionNumber']!r}, expected 1"
    )

    deadline = time.monotonic() + 60
    listed = _templates_named(ec2, name)
    while not listed and time.monotonic() < deadline:
        time.sleep(2)
        listed = _templates_named(ec2, name)
    assert [t["LaunchTemplateId"] for t in listed] == [lt_id], (
        f"{len(listed)} template(s) carry the name after the replay, expected only the first"
    )
    assert listed[0]["LatestVersionNumber"] == 1 and listed[0]["DefaultVersionNumber"] == 1, (
        f"after the replay the template reads latest {listed[0]['LatestVersionNumber']!r}, "
        f"default {listed[0]['DefaultVersionNumber']!r}"
    )
    versions = []
    for page in ec2.get_paginator("describe_launch_template_versions").paginate(LaunchTemplateId=lt_id):
        versions.extend(page["LaunchTemplateVersions"])
    assert [v["VersionNumber"] for v in versions] == [1], (
        f"versions after the replay: {[v['VersionNumber'] for v in versions]!r}"
    )
    assert versions[0]["VersionDescription"] == "first", (
        f"version 1 description read {versions[0].get('VersionDescription')!r}"
    )

    fresh = dict(request, ClientToken=ctx.unique_name("tok-"))
    got = _refusal(lambda: ec2.create_launch_template(**fresh))
    assert got == (
        "InvalidLaunchTemplateName.AlreadyExistsException",
        "Launch template name already in use.",
    ), f"a new token for the taken name answered {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
