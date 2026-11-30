"""asgssh-launch-template-default-version-delete-rejected."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asgssh-launch-template-default-version-delete-rejected"
GROUP = "negative-boundary"
SERVICES = ["ec2"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """The default version of a launch template cannot be deleted; a non-default one can, and
    its version number is never reused by a later CreateLaunchTemplateVersion call.
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-asgssh-lt-")
    lt_id = ec2.create_launch_template(
        LaunchTemplateName=name, LaunchTemplateData={"InstanceType": "t3.micro"},
        TagSpecifications=_tagspec("launch-template", name))["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(LaunchTemplateId=lt_id),
                             "InvalidLaunchTemplateId.NotFound"))
    ec2.create_launch_template_version(LaunchTemplateId=lt_id, SourceVersion="1",
                                       LaunchTemplateData={"InstanceType": "t3.small"})

    def numbers() -> list[tuple[int, bool]]:
        return sorted((v["VersionNumber"], v["DefaultVersion"]) for v in
                      ec2.describe_launch_template_versions(
                          LaunchTemplateId=lt_id)["LaunchTemplateVersions"])

    assert numbers() == [(1, True), (2, False)], f"versions before the delete: {numbers()!r}"
    code, message = _error(lambda: ec2.delete_launch_template_versions(
        LaunchTemplateId=lt_id, Versions=["1"]))
    assert code == "InvalidParameterValue", (
        f"deleting the default version must be refused; got {code!r}")
    expected_message = ("The default version cannot be deleted. Either specify another version "
                        "as default or delete the launch template.")
    assert message == expected_message, f"expected {expected_message!r}, got {message!r}"
    assert numbers() == [(1, True), (2, False)], f"the refusal changed the versions: {numbers()!r}"

    # Positive control: the non-default version deletes, and the default survives.
    resp = ec2.delete_launch_template_versions(LaunchTemplateId=lt_id, Versions=["2"])
    done = [r["VersionNumber"] for r in resp.get("SuccessfullyDeletedLaunchTemplateVersions") or []]
    assert done == [2], f"version 2 should be reported deleted; response {resp!r}"
    assert numbers() == [(1, True)], f"only the default should remain; got {numbers()!r}"

    # The deleted slot is never recycled: the next version minted is 3, not 2.
    v3 = ec2.create_launch_template_version(LaunchTemplateId=lt_id, SourceVersion="1",
                                            LaunchTemplateData={"InstanceType": "t3.medium"})
    v3_number = v3["LaunchTemplateVersion"]["VersionNumber"]
    assert v3_number == 3, f"expected the next version after deleting 2 to be numbered 3, got {v3_number}"
    assert numbers() == [(1, True), (3, False)], (
        f"expected the deleted version 2 to stay gone beside the new version 3: {numbers()!r}")


def _error(fn) -> tuple[str, str]:
    """The AWS (code, message) fn() raises. RAISES when the call succeeds: real AWS rejects it."""
    try:
        fn()
    except ClientError as exc:
        error = exc.response["Error"]
        return error["Code"], error.get("Message")
    raise AssertionError("the call SUCCEEDED; real AWS rejects it, so there is no error")


def _tagspec(resource_type: str, name: str) -> list[dict]:
    """Tag at CREATE, in the same call."""
    return [{"ResourceType": resource_type,
             "Tags": [{"Key": "sim2real", "Value": "asgssh"}, {"Key": "Name", "Value": name}]}]


def _teardown(undo, *not_found: str):
    """A cleanup running undo() where a failed delete raises.

    Only the resource's own not_found codes mean it is gone.
    """
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise
    return run_undo

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
