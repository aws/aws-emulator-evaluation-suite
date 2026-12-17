"""hosted-version-get-returns-each-member-the-create-set."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "hosted-version-get-returns-each-member-the-create-set"
GROUP = "representation"
SERVICES = ["appconfig"]

_TAGS = {"sim2real": "hosted-version-members"}
_ID = "[a-z0-9]{4,7}"


def _teardown(undo, *not_found):
    """A cleanup that returns only on the resource's own not-found codes and raises otherwise."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _bytes(value) -> bytes:
    """The blob payload as bytes, whether the SDK hands back bytes or a stream."""
    return value.read() if hasattr(value, "read") else value


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetHostedConfigurationVersion returns every member CreateHostedConfigurationVersion set,
    with the value it was given, and the version number the create minted.
    """
    ac = ctx.client("appconfig")
    app_id = ac.create_application(Name=ctx.unique_name("sim2real-hvm-app-"), Tags=_TAGS)["Id"]
    assert re.fullmatch(_ID, app_id), (
        f"CreateApplication returned application id {app_id!r}, not {_ID}")
    ctx.on_cleanup(_teardown(lambda: ac.delete_application(ApplicationId=app_id),
                             "ResourceNotFoundException"))
    profile_id = ac.create_configuration_profile(
        ApplicationId=app_id, Name=ctx.unique_name("sim2real-hvm-cp-"), LocationUri="hosted",
        Tags=_TAGS,
    )["Id"]
    assert re.fullmatch(_ID, profile_id), (
        f"CreateConfigurationProfile returned profile id {profile_id!r}, not {_ID}")
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_configuration_profile(ApplicationId=app_id,
                                                ConfigurationProfileId=profile_id),
        "ResourceNotFoundException"))

    content = b"colour=teal\nretries=4\n"
    content_type = "text/plain"
    description = "plain text settings for the reader service"
    label = "release-north"
    created = ac.create_hosted_configuration_version(
        ApplicationId=app_id, ConfigurationProfileId=profile_id, Content=content,
        ContentType=content_type, Description=description, VersionLabel=label,
    )
    number = created["VersionNumber"]
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_hosted_configuration_version(
            ApplicationId=app_id, ConfigurationProfileId=profile_id, VersionNumber=number),
        "ResourceNotFoundException"))
    assert number == 1, f"the first hosted version of a new profile was numbered {number!r}, not 1"

    got = ac.get_hosted_configuration_version(
        ApplicationId=app_id, ConfigurationProfileId=profile_id, VersionNumber=number)
    assert got["ApplicationId"] == app_id, (
        f"Get returned an ApplicationId of {len(got['ApplicationId'] or '')} chars, not the one created")
    assert got["ConfigurationProfileId"] == profile_id, (
        "Get returned a ConfigurationProfileId other than the one created")
    assert got["VersionNumber"] == number, (
        f"Get returned VersionNumber {got['VersionNumber']!r}, the create minted {number!r}")
    body = _bytes(got["Content"])
    assert body == content, f"Get returned Content {body!r}, the create sent {content!r}"
    assert got["ContentType"] == content_type, (
        f"Get returned ContentType {got['ContentType']!r}, the create sent {content_type!r}")
    assert got["Description"] == description, (
        f"Get returned Description {got['Description']!r}, the create sent {description!r}")
    assert got["VersionLabel"] == label, (
        f"Get returned VersionLabel {got['VersionLabel']!r}, the create sent {label!r}")

    listed = [
        item
        for page in ac.get_paginator("list_hosted_configuration_versions").paginate(
            ApplicationId=app_id, ConfigurationProfileId=profile_id)
        for item in page["Items"]
    ]
    summary = [(i["VersionNumber"], i.get("ContentType"), i.get("Description"),
                i.get("VersionLabel")) for i in listed]
    assert summary == [(number, content_type, description, label)], (
        f"ListHostedConfigurationVersions summarised the profile as {summary!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
