"""hosted-version-through-another-application-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "hosted-version-through-another-application-rejected"
GROUP = "error-semantics"
SERVICES = ["appconfig"]

_TAGS = {"sim2real": "hosted-version-owner"}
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
    raise AssertionError(f"expected the call to be refused, but it returned {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A hosted version addressed to a profile through an application that does not own it is
    refused as not found and lands in neither application; through its owner the same call works.
    """
    ac = ctx.client("appconfig")
    owner = ac.create_application(Name=ctx.unique_name("sim2real-hvo-own-"), Tags=_TAGS)["Id"]
    assert re.fullmatch(_ID, owner), (
        f"CreateApplication returned application id {owner!r}, not {_ID}")
    ctx.on_cleanup(_teardown(lambda: ac.delete_application(ApplicationId=owner),
                             "ResourceNotFoundException"))
    other = ac.create_application(Name=ctx.unique_name("sim2real-hvo-oth-"), Tags=_TAGS)["Id"]
    assert re.fullmatch(_ID, other), (
        f"CreateApplication returned application id {other!r}, not {_ID}")
    assert other != owner, "two CreateApplication calls returned the same id"
    ctx.on_cleanup(_teardown(lambda: ac.delete_application(ApplicationId=other),
                             "ResourceNotFoundException"))
    profile = ac.create_configuration_profile(
        ApplicationId=owner, Name=ctx.unique_name("sim2real-hvo-cp-"), LocationUri="hosted",
        Tags=_TAGS)["Id"]
    assert re.fullmatch(_ID, profile), (
        f"CreateConfigurationProfile returned profile id {profile!r}, not {_ID}")
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_configuration_profile(ApplicationId=owner, ConfigurationProfileId=profile),
        "ResourceNotFoundException"))

    content = b'{"mode": "amber"}'
    got = _refusal(lambda: ac.create_hosted_configuration_version(
        ApplicationId=other, ConfigurationProfileId=profile, Content=content,
        ContentType="application/json"))
    missing = (f"Configuration Profile with Application Id {other} and Configuration Profile Id "
               f"{profile} could not be found for account {ctx.account}.")
    assert got == ("ResourceNotFoundException", missing, 404), (
        f"a create through the non-owning application gave {got[0]!r} {got[2]!r}")
    owned = [item["VersionNumber"]
             for page in ac.get_paginator("list_hosted_configuration_versions").paginate(
                 ApplicationId=owner, ConfigurationProfileId=profile)
             for item in page["Items"]]
    assert owned == [], f"the refused create left versions {owned!r} under the owning application"
    listed = _refusal(lambda: ac.list_hosted_configuration_versions(
        ApplicationId=other, ConfigurationProfileId=profile))
    assert listed == ("ResourceNotFoundException", missing, 404), (
        f"listing the profile through the non-owning application gave {listed[0]!r} {listed[2]!r}")

    created = ac.create_hosted_configuration_version(
        ApplicationId=owner, ConfigurationProfileId=profile, Content=content,
        ContentType="application/json")
    number = created["VersionNumber"]
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_hosted_configuration_version(
            ApplicationId=owner, ConfigurationProfileId=profile, VersionNumber=number),
        "ResourceNotFoundException"))
    assert number == 1, f"the owner's first hosted version was numbered {number!r}, not 1"
    body = ac.get_hosted_configuration_version(
        ApplicationId=owner, ConfigurationProfileId=profile, VersionNumber=number)["Content"]
    body = body.read() if hasattr(body, "read") else body
    assert body == content, f"the owner's version holds {body!r}, the create sent {content!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
