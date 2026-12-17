"""list-configuration-profiles-unissued-next-token-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-configuration-profiles-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["appconfig"]

_LABEL = {"sim2real": "appconfig-profile-forged-token"}
_FORGED = "c2ltMnJlYWwtbmV2ZXItaXNzdWVk"
_ID = re.compile(r"[a-z0-9]{4,7}")


def _teardown(undo, *not_found: str):
    """A cleanup that raises unless ``undo`` succeeds or reports one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListConfigurationProfiles refuses a NextToken the service never issued with
    BadRequestException, while the token it did issue continues the listing.

    Reference: https://docs.aws.amazon.com/appconfig/2019-10-09/APIReference/API_ListConfigurationProfiles.html
    """
    ac = ctx.client("appconfig")
    gone = "ResourceNotFoundException"

    app_id = ac.create_application(Name=ctx.unique_name("sim2real-cptok-app-"), Tags=_LABEL)["Id"]
    ctx.on_cleanup(_teardown(lambda: ac.delete_application(ApplicationId=app_id), gone))
    assert _ID.fullmatch(app_id), f"application id {app_id!r} is not 4-7 lowercase letters or digits"
    made: set[str] = set()
    for n in range(2):
        pid = ac.create_configuration_profile(
            ApplicationId=app_id,
            Name=ctx.unique_name(f"sim2real-cptok-p{n}-"),
            LocationUri="hosted",
            Tags=_LABEL,
        )["Id"]
        ctx.on_cleanup(
            _teardown(
                lambda p=pid: ac.delete_configuration_profile(ApplicationId=app_id, ConfigurationProfileId=p),
                gone,
            )
        )
        assert _ID.fullmatch(pid), f"profile id {pid!r} is not 4-7 lowercase letters or digits"
        made.add(pid)
    assert len(made) == 2, "the two creates returned the same profile id"

    deadline = time.monotonic() + 60
    first = ac.list_configuration_profiles(ApplicationId=app_id, MaxResults=1)
    while not first.get("NextToken") and time.monotonic() < deadline:
        time.sleep(2)
        first = ac.list_configuration_profiles(ApplicationId=app_id, MaxResults=1)
    issued = first.get("NextToken")
    assert isinstance(issued, str) and 1 <= len(issued) <= 2048, (
        f"one of two profiles per page left NextToken {type(issued).__name__} of length "
        f"{len(issued) if isinstance(issued, str) else None}, expected a string of 1-2048 characters"
    )
    assert issued != _FORGED, "the issued NextToken equals the unissued one"
    head = [p["Id"] for p in first["Items"]]

    def _continue(token: str):
        return ac.list_configuration_profiles(ApplicationId=app_id, MaxResults=1, NextToken=token)

    code, message = _refusal(lambda: _continue(_FORGED))
    assert code == "BadRequestException", f"an unissued NextToken was refused with {code!r}: {message!r}"
    assert message == "Bad 'NextToken'.", f"unissued NextToken message was {message!r}"

    # The issued token is followed to the end; a trailing empty page is legal.
    tail: list[str] = []
    token = issued
    for _ in range(5):
        rest = _continue(token)
        tail.extend(p["Id"] for p in rest["Items"])
        token = rest.get("NextToken")
        if not token:
            break
    assert token is None, "the issued token led to a listing that did not end within five pages"
    assert sorted(head + tail) == sorted(made), (
        f"the issued token continued to {tail!r} after {head!r}; expected the two profiles {sorted(made)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
