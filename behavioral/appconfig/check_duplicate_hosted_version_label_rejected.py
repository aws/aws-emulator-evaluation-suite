"""duplicate-hosted-version-label-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "duplicate-hosted-version-label-rejected"
GROUP = "versioning"
SERVICES = ["appconfig"]

_TAGS = {"sim2real": "version-label-unique"}
_ID = r"[a-z0-9]{4,7}"


def _guarded(undo, *gone_codes):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _refused(fn):
    """(code, message, status) of the error ``fn`` raises; a success is itself a failure."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", ""), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _labels(ac, app_id, profile_id):
    """{version number: label} of every hosted version the profile lists."""
    pages = ac.get_paginator("list_hosted_configuration_versions").paginate(
        ApplicationId=app_id, ConfigurationProfileId=profile_id)
    return {item["VersionNumber"]: item.get("VersionLabel") for page in pages for item in page["Items"]}


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A VersionLabel already held by a hosted version of the profile is refused with
    BadRequestException naming that version, and nothing is stored; a fresh label is accepted.
    """
    ac = ctx.client("appconfig")
    app = ac.create_application(Name=ctx.unique_name("sim2real-vlab-"), Tags=_TAGS)["Id"]
    assert re.fullmatch(_ID, app), f"CreateApplication returned id {app!r}, not {_ID}"
    ctx.on_cleanup(_guarded(lambda: ac.delete_application(ApplicationId=app),
                            "ResourceNotFoundException"))
    profile = ac.create_configuration_profile(ApplicationId=app, Name="labelled", LocationUri="hosted",
                                              Tags=_TAGS)["Id"]
    assert re.fullmatch(_ID, profile), f"CreateConfigurationProfile returned id {profile!r}, not {_ID}"
    ctx.on_cleanup(_guarded(lambda: ac.delete_configuration_profile(
        ApplicationId=app, ConfigurationProfileId=profile, DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException"))

    def store(content, label):
        made = ac.create_hosted_configuration_version(
            ApplicationId=app, ConfigurationProfileId=profile, Content=content,
            ContentType="application/json", VersionLabel=label)
        number = made["VersionNumber"]
        ctx.on_cleanup(_guarded(lambda n=number: ac.delete_hosted_configuration_version(
            ApplicationId=app, ConfigurationProfileId=profile, VersionNumber=n),
            "ResourceNotFoundException"))
        return made

    first = store(b'{"tier": "bronze"}', "release-north")
    assert (first["VersionNumber"], first.get("VersionLabel")) == (1, "release-north"), (
        f"the first version came back as {(first['VersionNumber'], first.get('VersionLabel'))!r}")

    got = _refused(lambda: store(b'{"tier": "silver"}', "release-north"))
    expected = ("BadRequestException",
                "The version label 'release-north' has already been assigned to hosted configuration "
                "version 1. Please provide a different version label to create your hosted "
                "configuration version.", 400)
    assert got == expected, f"reusing a held label gave {got!r}"
    held = _labels(ac, app, profile)
    assert held == {1: "release-north"}, f"after the refused create the profile lists {held!r}"

    # Legal neighbour: the same content under a label no version holds is stored as version 2.
    second = store(b'{"tier": "silver"}', "release-south")
    assert (second["VersionNumber"], second.get("VersionLabel")) == (2, "release-south"), (
        f"the fresh-label version came back as {(second['VersionNumber'], second.get('VersionLabel'))!r}")
    body = ac.get_hosted_configuration_version(
        ApplicationId=app, ConfigurationProfileId=profile, VersionNumber=2)["Content"].read()
    assert body == b'{"tier": "silver"}', f"version 2 reads back as {body!r}"
    final = _labels(ac, app, profile)
    assert final == {1: "release-north", 2: "release-south"}, f"the profile finally lists {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
