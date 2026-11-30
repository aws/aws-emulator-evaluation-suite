"""asgssh-launch-template-version-from-missing-source-rejected."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asgssh-launch-template-version-from-missing-source-rejected"
GROUP = "negative-boundary"
SERVICES = ["ec2"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CreateLaunchTemplateVersion naming a missing SourceVersion is refused and mints no
    version; the identical call from the real source version succeeds and inherits its fields.
    """
    ec2 = ctx.client("ec2")
    key = ctx.unique_name("sim2real-asgssh-key-")
    ec2.create_key_pair(KeyName=key, TagSpecifications=_tagspec("key-pair", key))
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_key_pair(KeyName=key)))
    name = ctx.unique_name("sim2real-asgssh-lt-")
    lt_id = ec2.create_launch_template(
        LaunchTemplateName=name, LaunchTemplateData={"InstanceType": "t3.micro"},
        TagSpecifications=_tagspec("launch-template", name))["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_launch_template(LaunchTemplateId=lt_id)))

    code, message = _error(lambda: ec2.create_launch_template_version(
        LaunchTemplateId=lt_id, SourceVersion="9", LaunchTemplateData={"KeyName": key}))
    assert code == "InvalidLaunchTemplateId.VersionNotFound", (
        f"SourceVersion 9 does not exist and must be refused; got {code!r}")
    expected_message = "Launch template version does not exist."
    assert message == expected_message, f"expected message {expected_message!r}, got {message!r}"
    versions = [v["VersionNumber"] for v in ec2.describe_launch_template_versions(
        LaunchTemplateId=lt_id)["LaunchTemplateVersions"]]
    assert versions == [1], f"the refusal must not mint a version; versions are {versions!r}"

    # Positive control: from version 1 the same data is accepted and inherits the instance type.
    v2 = ec2.create_launch_template_version(
        LaunchTemplateId=lt_id, SourceVersion="1",
        LaunchTemplateData={"KeyName": key})["LaunchTemplateVersion"]
    got = (v2["VersionNumber"], v2["LaunchTemplateData"])
    assert got == (2, {"InstanceType": "t3.micro", "KeyName": key}), (
        f"the control version should be 2 with the inherited type plus the key; got {got!r}")


def _error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises. RAISES when the call succeeds: real AWS rejects it."""
    try:
        result = fn()
    except ClientError as exc:
        error = exc.response["Error"]
        return error["Code"], error["Message"]
    raise AssertionError(f"the call SUCCEEDED; real AWS rejects it, but it returned {result!r}")


def _tagspec(resource_type: str, name: str) -> list[dict]:
    """Tag at CREATE, in the same call."""
    return [{"ResourceType": resource_type,
             "Tags": [{"Key": "sim2real", "Value": "asgssh"}, {"Key": "Name", "Value": name}]}]


def _teardown(fn, *, timeout_s: float = 180.0) -> None:
    """Run one delete for on_cleanup: retry a dependency that is still draining, then raise.

    A NotFound counts as done. Anything else, once the deadline passes, raises so the runner
    records the failed delete instead of a cleanup that silently leaked.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if "NotFound" in code or code == "NoSuchEntity":
                return
            retryable = code in ("DependencyViolation", "InvalidNetworkInterface.InUse",
                                 "DeleteConflict", "ResourceInUse", "ScalingActivityInProgress")
            if not retryable or time.monotonic() > deadline:
                raise
        time.sleep(5.0)

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
