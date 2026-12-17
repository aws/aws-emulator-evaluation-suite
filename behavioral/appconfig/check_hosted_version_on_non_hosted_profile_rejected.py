"""hosted-version-on-non-hosted-profile-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "hosted-version-on-non-hosted-profile-rejected"
GROUP = "error-semantics"
SERVICES = ["appconfig"]

_TAGS = {"sim2real": "hosted-version-location"}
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


def _refusal(fn):
    """(code, message, HTTP status) of the ClientError fn raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message"), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"expected the create to be refused, but it returned {result!r}")


def _versions(ac, app_id: str, profile_id: str) -> list:
    pages = ac.get_paginator("list_hosted_configuration_versions").paginate(
        ApplicationId=app_id, ConfigurationProfileId=profile_id)
    return [item["VersionNumber"] for page in pages for item in page["Items"]]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateHostedConfigurationVersion is refused on a profile whose LocationUri is not hosted,
    stores nothing there, and the same content is accepted by a hosted profile of the application.
    """
    ac = ctx.client("appconfig")
    app_id = ac.create_application(Name=ctx.unique_name("sim2real-hvl-app-"), Tags=_TAGS)["Id"]
    assert re.fullmatch(_ID, app_id), (
        f"CreateApplication returned application id {app_id!r}, not {_ID}")
    ctx.on_cleanup(_teardown(lambda: ac.delete_application(ApplicationId=app_id),
                             "ResourceNotFoundException"))
    location = f"codepipeline://{ctx.unique_name('sim2real-hvl-pipe-')}"
    external = ac.create_configuration_profile(
        ApplicationId=app_id, Name=ctx.unique_name("sim2real-hvl-ext-"), LocationUri=location,
        Tags=_TAGS)["Id"]
    assert re.fullmatch(_ID, external), (
        f"CreateConfigurationProfile returned profile id {external!r}, not {_ID}")
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_configuration_profile(ApplicationId=app_id, ConfigurationProfileId=external),
        "ResourceNotFoundException"))
    hosted = ac.create_configuration_profile(
        ApplicationId=app_id, Name=ctx.unique_name("sim2real-hvl-hosted-"), LocationUri="hosted",
        Tags=_TAGS)["Id"]
    assert re.fullmatch(_ID, hosted), (
        f"CreateConfigurationProfile returned profile id {hosted!r}, not {_ID}")
    assert hosted != external, "two CreateConfigurationProfile calls returned the same id"
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_configuration_profile(ApplicationId=app_id, ConfigurationProfileId=hosted),
        "ResourceNotFoundException"))

    content = b"threshold=12\n"
    got = _refusal(lambda: ac.create_hosted_configuration_version(
        ApplicationId=app_id, ConfigurationProfileId=external, Content=content,
        ContentType="text/plain"))
    want = ("BadRequestException", f"Invalid location URI (must be 'hosted'): {location}", 400)
    assert got == want, f"a hosted version on a CodePipeline-backed profile gave {got!r}"
    stored = _versions(ac, app_id, external)
    assert stored == [], f"the refused create left versions {stored!r} on the non-hosted profile"

    control = ac.create_hosted_configuration_version(
        ApplicationId=app_id, ConfigurationProfileId=hosted, Content=content,
        ContentType="text/plain")
    number = control["VersionNumber"]
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_hosted_configuration_version(
            ApplicationId=app_id, ConfigurationProfileId=hosted, VersionNumber=number),
        "ResourceNotFoundException"))
    hosted_versions = _versions(ac, app_id, hosted)
    assert hosted_versions == [number], (
        f"the hosted profile lists {hosted_versions!r}, expected only {number!r}")
    body = ac.get_hosted_configuration_version(
        ApplicationId=app_id, ConfigurationProfileId=hosted, VersionNumber=number)["Content"]
    body = body.read() if hasattr(body, "read") else body
    assert body == content, f"the hosted profile stored {body!r}, the create sent {content!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
