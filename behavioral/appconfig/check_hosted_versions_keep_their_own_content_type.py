"""hosted-versions-keep-their-own-content-type."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "hosted-versions-keep-their-own-content-type"
GROUP = "hosted-configuration-version"
SERVICES = ["appconfig"]

_LABEL = {"sim2real": "hosted-versions-keep-their-own-content-type"}

# One profile, three versions, each with a different media type and a body in that format.
_VERSIONS = (
    ("text/plain; charset=utf-8", "greeting=héllo\nwidth=80\n".encode("utf-8")),
    ("application/x-yaml", b"pool:\n  size: 3\n  idle: 30s\n"),
    ("application/vnd.example.settings+xml", b"<settings><size>3</size></settings>"),
)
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


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "plane:data",
      "dp:api")
def run(ctx) -> None:
    """Each hosted version keeps the media type and bytes it was written with: versions of one profile
    in different formats read back individually and list with their own ContentType.

    Reference: https://docs.aws.amazon.com/appconfig/latest/userguide/appconfig-free-form-configurations-creating.html
    """
    ac = ctx.client("appconfig")
    app = _id(ac.create_application(
        Name=ctx.unique_name("sim2real-acct-app-"), Tags=_LABEL)["Id"], "application")
    ctx.on_cleanup(_teardown(lambda: ac.delete_application(ApplicationId=app),
                             "ResourceNotFoundException"))
    profile = ac.create_configuration_profile(
        ApplicationId=app, Name=ctx.unique_name("sim2real-acct-prof-"), LocationUri="hosted",
        Type="AWS.Freeform", Tags=_LABEL)["Id"]
    _id(profile, "configuration profile")
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_configuration_profile(ApplicationId=app, ConfigurationProfileId=profile),
        "ResourceNotFoundException"))

    written = {}
    for media_type, body in _VERSIONS:
        made = ac.create_hosted_configuration_version(
            ApplicationId=app, ConfigurationProfileId=profile, Content=body,
            ContentType=media_type)
        number = made["VersionNumber"]
        ctx.on_cleanup(_teardown(
            lambda n=number: ac.delete_hosted_configuration_version(
                ApplicationId=app, ConfigurationProfileId=profile, VersionNumber=n),
            "ResourceNotFoundException"))
        assert made["ContentType"] == media_type, (
            f"version {number} was created as {made['ContentType']!r}, sent {media_type!r}")
        written[number] = (media_type, body)
    assert sorted(written) == [1, 2, 3], f"the three writes got version numbers {sorted(written)!r}"

    for number, (media_type, body) in written.items():
        got = ac.get_hosted_configuration_version(
            ApplicationId=app, ConfigurationProfileId=profile, VersionNumber=number)
        content = got["Content"].read()
        assert (got["ContentType"], content) == (media_type, body), (
            f"version {number} read back as ({got['ContentType']!r}, {content!r}); "
            f"written as ({media_type!r}, {body!r})")

    listed = {v["VersionNumber"]: v["ContentType"]
              for page in ac.get_paginator("list_hosted_configuration_versions").paginate(
                  ApplicationId=app, ConfigurationProfileId=profile)
              for v in page["Items"]}
    expected = {n: t for n, (t, _) in written.items()}
    assert listed == expected, f"the profile lists versions {listed!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
