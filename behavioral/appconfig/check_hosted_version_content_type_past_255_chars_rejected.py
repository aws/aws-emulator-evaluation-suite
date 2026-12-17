"""hosted-version-content-type-past-255-chars-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "hosted-version-content-type-past-255-chars-rejected"
GROUP = "hosted-configuration-version"
SERVICES = ["appconfig"]

_LABEL = {"sim2real": "hosted-version-content-type-past-255-chars-rejected"}
_MAX = 255
_PREFIX = "application/vnd."
_ID = re.compile(r"[a-z0-9]{4,7}")


def _id(value: str, what: str) -> str:
    """Return ``value`` once it has the documented AppConfig id form."""
    assert isinstance(value, str) and _ID.fullmatch(value), f"{what} id {value!r} is not an AppConfig id"
    return value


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


def _media_type(length: int) -> str:
    return _PREFIX + "q" * (length - len(_PREFIX))


def _refused(call) -> tuple[str, str, int]:
    """(code, message, HTTP status) of the refusal ``call`` raises; an acceptance fails loudly."""
    try:
        got = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", ""), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"a {_MAX + 1}-character ContentType was accepted: version "
                         f"{got.get('VersionNumber')!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A hosted version's ContentType of 255 characters is stored and read back whole; one character
    more is refused and leaves no version behind.

    Reference: https://docs.aws.amazon.com/appconfig/2019-10-09/APIReference/API_CreateHostedConfigurationVersion.html
    """
    ac = ctx.client("appconfig")
    app = _id(ac.create_application(
        Name=ctx.unique_name("sim2real-acln-app-"), Tags=_LABEL)["Id"], "application")
    ctx.on_cleanup(_teardown(lambda: ac.delete_application(ApplicationId=app),
                             "ResourceNotFoundException"))
    profile = ac.create_configuration_profile(
        ApplicationId=app, Name=ctx.unique_name("sim2real-acln-prof-"), LocationUri="hosted",
        Type="AWS.Freeform", Tags=_LABEL)["Id"]
    _id(profile, "configuration profile")
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_configuration_profile(ApplicationId=app, ConfigurationProfileId=profile),
        "ResourceNotFoundException"))

    at_limit = _media_type(_MAX)
    over = _media_type(_MAX + 1)
    assert (len(at_limit), len(over)) == (_MAX, _MAX + 1)
    body = b"threshold=12\n"

    refused = _refused(lambda: ac.create_hosted_configuration_version(
        ApplicationId=app, ConfigurationProfileId=profile, Content=body, ContentType=over))
    expected = ("BadRequestException",
                f"1 validation error detected: Value '{over}' at 'contentType' failed to satisfy "
                f"constraint: Member must have length less than or equal to {_MAX}", 400)
    assert refused == expected, (
        f"a {_MAX + 1}-character ContentType was answered {refused!r}")
    before = ac.list_hosted_configuration_versions(
        ApplicationId=app, ConfigurationProfileId=profile)["Items"]
    assert before == [], f"the refused write left versions {before!r}"

    made = ac.create_hosted_configuration_version(
        ApplicationId=app, ConfigurationProfileId=profile, Content=body, ContentType=at_limit)
    number = made["VersionNumber"]
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_hosted_configuration_version(
            ApplicationId=app, ConfigurationProfileId=profile, VersionNumber=number),
        "ResourceNotFoundException"))
    assert number == 1, f"the first stored version is numbered {number!r}, expected 1"

    got = ac.get_hosted_configuration_version(
        ApplicationId=app, ConfigurationProfileId=profile, VersionNumber=number)
    content = got["Content"].read()
    assert got["ContentType"] == at_limit, (
        f"the {_MAX}-character ContentType read back as {len(got['ContentType'])} characters")
    assert content == body, f"the stored bytes read back as {content!r}"
    listed = [(v["VersionNumber"], v["ContentType"]) for v in ac.list_hosted_configuration_versions(
        ApplicationId=app, ConfigurationProfileId=profile)["Items"]]
    assert listed == [(1, at_limit)], f"the profile lists {len(listed)} version(s): {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
