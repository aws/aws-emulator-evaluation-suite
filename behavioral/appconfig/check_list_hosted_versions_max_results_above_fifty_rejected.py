"""list-hosted-versions-max-results-above-fifty-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-hosted-versions-max-results-above-fifty-rejected"
GROUP = "hosted-configuration-version"
SERVICES = ["appconfig"]

_TAG = "hosted-list-page-cap"
_SHORT_ID = r"[a-z0-9]{4,7}"


def _drop(undo):
    """Run ``undo``, treating ResourceNotFoundException as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return call


def _refusal(fn):
    """(code, message) of the refusal ``fn`` raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was expected to be refused but returned {answer!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """ListHostedConfigurationVersions refuses MaxResults 51 with BadRequestException, while 50 and
    1 are honoured on the same profile, 1 returning a single version and a token for the next.

    Reference: https://docs.aws.amazon.com/appconfig/2019-10-09/APIReference/API_ListHostedConfigurationVersions.html
    """
    ac = ctx.client("appconfig")
    app_id = ac.create_application(
        Name=ctx.unique_name("sim2real-lpc-app-"), Tags={"sim2real": _TAG})["Id"]
    ctx.on_cleanup(_drop(lambda a=app_id: ac.delete_application(ApplicationId=a)))
    assert re.fullmatch(_SHORT_ID, app_id), (
        f"CreateApplication returned an Id of unexpected form ({len(app_id)} chars)"
    )
    profile_id = ac.create_configuration_profile(
        ApplicationId=app_id, Name=ctx.unique_name("sim2real-lpc-cp-"), LocationUri="hosted",
        Tags={"sim2real": _TAG},
    )["Id"]
    ctx.on_cleanup(_drop(
        lambda a=app_id, p=profile_id: ac.delete_configuration_profile(
            ApplicationId=a, ConfigurationProfileId=p)))
    assert re.fullmatch(_SHORT_ID, profile_id), (
        f"CreateConfigurationProfile returned an Id of unexpected form ({len(profile_id)} chars)"
    )

    numbers = []
    for body in (b"page=one", b"page=two"):
        n = ac.create_hosted_configuration_version(
            ApplicationId=app_id, ConfigurationProfileId=profile_id, Content=body,
            ContentType="text/plain")["VersionNumber"]
        ctx.on_cleanup(_drop(
            lambda v=n: ac.delete_hosted_configuration_version(
                ApplicationId=app_id, ConfigurationProfileId=profile_id, VersionNumber=v)))
        numbers.append(n)

    at_cap = ac.list_hosted_configuration_versions(
        ApplicationId=app_id, ConfigurationProfileId=profile_id, MaxResults=50)
    got = sorted(i["VersionNumber"] for i in at_cap["Items"])
    assert got == sorted(numbers), f"MaxResults=50 listed versions {got!r}, expected {sorted(numbers)!r}"
    assert "NextToken" not in at_cap, "MaxResults=50 over two versions still returned a NextToken"

    code, message = _refusal(lambda: ac.list_hosted_configuration_versions(
        ApplicationId=app_id, ConfigurationProfileId=profile_id, MaxResults=51))
    assert (code, message) == (
        "BadRequestException",
        "1 validation error detected: Value '51' at 'maxResults' failed to satisfy constraint: "
        "Member must have value less than or equal to 50",
    ), (
        f"MaxResults=51 was refused with {(code, message)!r}"
    )

    first = ac.list_hosted_configuration_versions(
        ApplicationId=app_id, ConfigurationProfileId=profile_id, MaxResults=1)
    assert len(first["Items"]) == 1, f"MaxResults=1 returned {len(first['Items'])} items"
    token = first.get("NextToken")
    assert isinstance(token, str) and 1 <= len(token) <= 2048, (
        f"MaxResults=1 over two versions returned NextToken of type {type(token).__name__}"
    )
    rest = ac.list_hosted_configuration_versions(
        ApplicationId=app_id, ConfigurationProfileId=profile_id, MaxResults=1, NextToken=token)
    seen = sorted([first["Items"][0]["VersionNumber"]] + [i["VersionNumber"] for i in rest["Items"]])
    assert seen == sorted(numbers), f"two pages of one listed {seen!r}, expected {sorted(numbers)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
