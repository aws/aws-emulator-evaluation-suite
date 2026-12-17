"""list-hosted-versions-unissued-next-token-rejected."""
from __future__ import annotations

import base64
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-hosted-versions-unissued-next-token-rejected"
GROUP = "hosted-versions"
SERVICES = ["appconfig"]

_TAG = {"sim2real": CHECK}
_ID = r"[a-z0-9]{4,7}"
# Within the documented 1-2048 length bound, but never handed out by the service.
_UNISSUED = base64.b64encode(b"page-two-of-a-listing-nobody-started").decode()


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the listing was expected to be refused but returned {answer!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListHostedConfigurationVersions refuses a NextToken it never issued, while the token it did
    issue resumes the listing at the version page one left out.
    """
    ac = ctx.client("appconfig")
    app_id = ac.create_application(Name=ctx.unique_name("sim2real-hvtok-app-"), Tags=_TAG)["Id"]
    ctx.on_cleanup(_teardown(lambda: ac.delete_application(ApplicationId=app_id),
                             "ResourceNotFoundException"))
    assert re.fullmatch(_ID, app_id), f"CreateApplication returned an id of unexpected form: {app_id!r}"
    profile_id = ac.create_configuration_profile(
        ApplicationId=app_id, Name=ctx.unique_name("sim2real-hvtok-cp-"), LocationUri="hosted",
        Tags=_TAG,
    )["Id"]
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_configuration_profile(ApplicationId=app_id, ConfigurationProfileId=profile_id),
        "ResourceNotFoundException"))
    assert re.fullmatch(_ID, profile_id), (
        f"CreateConfigurationProfile returned an id of unexpected form: {profile_id!r}"
    )

    numbers = []
    for body in (b"mode=read\n", b"mode=write\n"):
        number = ac.create_hosted_configuration_version(
            ApplicationId=app_id, ConfigurationProfileId=profile_id, Content=body,
            ContentType="text/plain",
        )["VersionNumber"]
        ctx.on_cleanup(_teardown(
            lambda v=number: ac.delete_hosted_configuration_version(
                ApplicationId=app_id, ConfigurationProfileId=profile_id, VersionNumber=v),
            "ResourceNotFoundException"))
        numbers.append(number)
    assert numbers == [1, 2], f"two hosted versions of a new profile were numbered {numbers!r}"

    first = ac.list_hosted_configuration_versions(
        ApplicationId=app_id, ConfigurationProfileId=profile_id, MaxResults=1)
    page_one = [i["VersionNumber"] for i in first["Items"]]
    issued = first.get("NextToken")
    assert len(page_one) == 1 and issued, (
        f"MaxResults=1 over two versions returned {page_one!r} with token present={bool(issued)}"
    )
    assert issued != _UNISSUED, "the service issued the very token used as the unissued one"

    code, message = _refusal(lambda: ac.list_hosted_configuration_versions(
        ApplicationId=app_id, ConfigurationProfileId=profile_id, MaxResults=1, NextToken=_UNISSUED))
    assert code == "BadRequestException", f"an unissued NextToken gave {code!r}"
    assert message == f"Invalid nextToken parameter {_UNISSUED}.", (
        f"an unissued NextToken was refused with {message!r}"
    )

    second = ac.list_hosted_configuration_versions(
        ApplicationId=app_id, ConfigurationProfileId=profile_id, MaxResults=1, NextToken=issued)
    page_two = [i["VersionNumber"] for i in second["Items"]]
    assert sorted(page_one + page_two) == numbers, (
        f"the issued token resumed at {page_two!r} after page one {page_one!r}"
    )
    assert "NextToken" not in second, "the last page of two versions still carried a NextToken"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
