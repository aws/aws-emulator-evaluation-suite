"""launch-template-ssm-version-and-label-aliases-resolve-independently."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "launch-template-ssm-version-and-label-aliases-resolve-independently"
GROUP = "resource-binding"
SERVICES = ["ec2"]

_X86 = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_ARM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64"
_MINIMAL = "/aws/service/ami-amazon-linux-latest/al2023-ami-minimal-kernel-default-x86_64"
_LABEL = "golden"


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


def _wait_for(read, want, *, budget_s: float, what: str):
    """Read until ``read()`` equals ``want``; raise naming the last answer when the budget ends."""
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        try:
            last = read()
        except ClientError as exc:
            last = exc.response["Error"]["Code"]
        if last == want:
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what}: expected {want!r} within {budget_s}s, last read {last!r}")
        time.sleep(2.0)


def _resolved(ec2, template_id: str) -> dict:
    """Version number -> ImageId of each version, its alias resolved (one version per read)."""
    out = {}
    for number in (1, 2, 3):
        versions = ec2.describe_launch_template_versions(
            LaunchTemplateId=template_id, Versions=[str(number)], ResolveAlias=True
        )["LaunchTemplateVersions"]
        assert len(versions) == 1, f"version {number} described as {versions!r}"
        out[versions[0]["VersionNumber"]] = versions[0]["LaunchTemplateData"].get("ImageId")
    return out


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """In a launch template, resolve:ssm:<name>:<version> pins that parameter version, :<label>
    follows the label when it moves, and a bare <name> follows a parameter version written after
    the template version was made.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/create-launch-template.html
    """
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    left = ctx.time_left()
    budget = 120.0 if left is None else max(10.0, min(120.0, left / 4))

    first_ami = ssm.get_parameter(Name=_X86)["Parameter"]["Value"]
    second_ami = ssm.get_parameter(Name=_ARM)["Parameter"]["Value"]
    third_ami = ssm.get_parameter(Name=_MINIMAL)["Parameter"]["Value"]
    for ami in (first_ami, second_ami, third_ami):
        assert re.fullmatch(r"ami-[0-9a-f]{8,17}", ami), f"public AMI parameter held {ami!r}"
    assert len({first_ami, second_ami, third_ami}) == 3, (
        f"the three public AMI parameters hold {first_ami!r}, {second_ami!r}, {third_ami!r}"
    )

    name = ctx.unique_name("sim2real-ltssmver-")
    put1 = ssm.put_parameter(
        Name=name, Value=first_ami, Type="String", DataType="aws:ec2:image",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _delete_parameter(ssm, name))
    assert put1["Version"] == 1, f"the first PutParameter answered version {put1['Version']!r}"
    # aws:ec2:image values are validated asynchronously; each version is readable once accepted.
    _wait_for(lambda: ssm.get_parameter(Name=f"{name}:1")["Parameter"]["Value"], first_ami,
              budget_s=budget, what="parameter version 1")
    put2 = ssm.put_parameter(
        Name=name, Value=second_ami, Type="String", DataType="aws:ec2:image", Overwrite=True
    )
    assert put2["Version"] == 2, f"the overwrite answered version {put2['Version']!r}"
    _wait_for(lambda: ssm.get_parameter(Name=f"{name}:2")["Parameter"]["Value"], second_ami,
              budget_s=budget, what="parameter version 2")
    labelled = ssm.label_parameter_version(Name=name, ParameterVersion=1, Labels=[_LABEL])
    assert labelled["InvalidLabels"] == [], f"label refused: {labelled['InvalidLabels']!r}"

    aliases = {1: f"resolve:ssm:{name}:1", 2: f"resolve:ssm:{name}:{_LABEL}", 3: f"resolve:ssm:{name}"}
    template = ec2.create_launch_template(
        LaunchTemplateName=ctx.unique_name("sim2real-ltssmver-lt-"),
        LaunchTemplateData={"ImageId": aliases[1], "InstanceType": "t3.micro"},
        TagSpecifications=[{"ResourceType": "launch-template",
                            "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )["LaunchTemplate"]
    template_id = template["LaunchTemplateId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(LaunchTemplateId=template_id),
                             "InvalidLaunchTemplateId.NotFound"))
    assert re.fullmatch(r"lt-[0-9a-f]{17}", template_id), f"launch template id {template_id!r}"
    for number in (2, 3):
        made = ec2.create_launch_template_version(
            LaunchTemplateId=template_id,
            LaunchTemplateData={"ImageId": aliases[number], "InstanceType": "t3.micro"},
        )["LaunchTemplateVersion"]
        assert made["VersionNumber"] == number, (
            f"the version made for {aliases[number]!r} is number {made['VersionNumber']!r}"
        )

    stored = ec2.describe_launch_template_versions(
        LaunchTemplateId=template_id, Versions=["1", "2", "3"]
    )["LaunchTemplateVersions"]
    stored_ids = {v["VersionNumber"]: v["LaunchTemplateData"].get("ImageId") for v in stored}
    assert stored_ids == aliases, f"unresolved reads returned {stored_ids!r}, expected {aliases!r}"

    want = {1: first_ami, 2: first_ami, 3: second_ami}
    resolved = _resolved(ec2, template_id)
    assert resolved == want, f"resolved ImageIds were {resolved!r}, expected {want!r}"

    # Moving the label to version 2 changes what the label alias resolves to, and nothing else.
    moved = ssm.label_parameter_version(Name=name, ParameterVersion=2, Labels=[_LABEL])
    assert moved["InvalidLabels"] == [], f"label move refused: {moved['InvalidLabels']!r}"
    after = {1: first_ami, 2: second_ami, 3: second_ami}
    _wait_for(lambda: _resolved(ec2, template_id), after, budget_s=budget,
              what="resolved ImageIds after the label moved to version 2")

    # A third parameter version, written after every template version exists, moves only the
    # bare-name alias; the pinned version and the label stay where they were.
    put3 = ssm.put_parameter(
        Name=name, Value=third_ami, Type="String", DataType="aws:ec2:image", Overwrite=True
    )
    assert put3["Version"] == 3, f"the second overwrite answered version {put3['Version']!r}"
    _wait_for(lambda: ssm.get_parameter(Name=f"{name}:3")["Parameter"]["Value"], third_ami,
              budget_s=budget, what="parameter version 3")
    latest = {1: first_ami, 2: second_ami, 3: third_ami}
    _wait_for(lambda: _resolved(ec2, template_id), latest, budget_s=budget,
              what="resolved ImageIds after parameter version 3 was written")
    history = ssm.get_parameter_history(Name=name)["Parameters"]
    labels = {h["Version"]: h.get("Labels", []) for h in history}
    assert labels == {1: [], 2: [_LABEL], 3: []}, f"parameter history labels are {labels!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
