"""hosted-version-under-never-created-application-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "hosted-version-under-never-created-application-rejected"
GROUP = "hosted-configuration"
SERVICES = ["appconfig"]

_TAGS = {"sim2real": "hosted-unknown-app"}
_ID = re.compile(r"[a-z0-9]{4,7}")


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """(code, message, status) of the error ``fn()`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return (exc.response["Error"]["Code"], exc.response["Error"].get("Message"),
                exc.response["ResponseMetadata"]["HTTPStatusCode"])
    raise AssertionError(f"expected the call to be refused, but it returned {result!r}")


def _versions(ac, app_id: str, profile_id: str) -> list:
    pages = ac.get_paginator("list_hosted_configuration_versions").paginate(
        ApplicationId=app_id, ConfigurationProfileId=profile_id)
    return sorted(item["VersionNumber"] for page in pages for item in page["Items"])


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateHostedConfigurationVersion naming an application id that was never created is refused
    with ResourceNotFoundException and stores no version, though the profile id it names is real.

    Reference: https://docs.aws.amazon.com/appconfig/2019-10-09/APIReference/API_CreateHostedConfigurationVersion.html
    """
    ac = ctx.client("appconfig")

    app_id = ac.create_application(Name=ctx.unique_name("sim2real-hua-app-"), Tags=_TAGS)["Id"]
    ctx.on_cleanup(_teardown(lambda: ac.delete_application(ApplicationId=app_id),
                             "ResourceNotFoundException"))
    assert _ID.fullmatch(app_id or ""), f"CreateApplication returned a malformed Id {app_id!r}"
    profile_id = ac.create_configuration_profile(
        ApplicationId=app_id, Name=ctx.unique_name("sim2real-hua-cp-"), LocationUri="hosted",
        Type="AWS.Freeform", Tags=_TAGS,
    )["Id"]
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_configuration_profile(ApplicationId=app_id,
                                                ConfigurationProfileId=profile_id),
        "ResourceNotFoundException"))
    assert _ID.fullmatch(profile_id or ""), (
        f"CreateConfigurationProfile returned a malformed Id {profile_id!r}")

    # A well-formed seven-character id that no CreateApplication returned.
    unknown_app = ctx.unique_name("u")[-7:].lower()
    assert _ID.fullmatch(unknown_app), f"the unknown application id {unknown_app!r} is malformed"
    assert unknown_app != app_id, "the unknown application id collided with the created one"
    payload = b'{"limit": 7}'

    got = _refusal(lambda: ac.create_hosted_configuration_version(
        ApplicationId=unknown_app, ConfigurationProfileId=profile_id, Content=payload,
        ContentType="application/json"))
    assert got == ("ResourceNotFoundException", f"Application with Id {unknown_app} could not be found for account {ctx.account}.", 404), (
        f"a hosted version under a never-created application gave {got!r}")

    assert _versions(ac, app_id, profile_id) == [], (
        "the refused create left a version under the real profile")

    created = ac.create_hosted_configuration_version(
        ApplicationId=app_id, ConfigurationProfileId=profile_id, Content=payload,
        ContentType="application/json")
    number = created["VersionNumber"]
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_hosted_configuration_version(
            ApplicationId=app_id, ConfigurationProfileId=profile_id, VersionNumber=number),
        "ResourceNotFoundException"))
    assert number == 1, f"the identical create under the real application was numbered {number!r}"
    stored = ac.get_hosted_configuration_version(
        ApplicationId=app_id, ConfigurationProfileId=profile_id, VersionNumber=number)["Content"]
    stored = stored.read() if hasattr(stored, "read") else stored
    assert stored == payload, f"the stored version holds {stored!r}, the create sent {payload!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
