"""authentication-profile-read-after-delete-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'authentication-profile-read-after-delete-rejected'
GROUP = 'authentication-profiles'
SERVICES = ['redshift']

_GONE = "AuthenticationProfileNotFoundFault"
_READ_GONE = (
    "The authentication profile does not exist. Check the name of the authentication profile "
    "and try the operation again."
)
_DELETE_GONE = "The authentication profile does not exist. Check the name and try the operation again."


def _refusal(fn) -> tuple[str, str, int]:
    """(code, message, HTTP status) of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
        return err["Code"], err.get("Message", ""), status
    raise AssertionError(f"expected a refusal, but the call returned {result!r}")


def _drop_profile(rs, name: str):
    def undo() -> None:
        try:
            rs.delete_authentication_profile(AuthenticationProfileName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != _GONE:
                raise
    return undo


def _profile_body(app: str) -> str:
    return json.dumps({"AllowDBUserOverride": "1", "App_Name": app})


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Once an authentication profile is deleted, reading it by name answers 404
    AuthenticationProfileNotFoundFault, a second delete is refused the same way, and a sibling
    profile created beside it still reads back with its own content."""
    rs = ctx.client("redshift")
    doomed = ctx.unique_name("sim2real-rsap-gone-")
    kept = ctx.unique_name("sim2real-rsap-kept-")

    rs.create_authentication_profile(
        AuthenticationProfileName=doomed, AuthenticationProfileContent=_profile_body("doomed")
    )
    ctx.on_cleanup(_drop_profile(rs, doomed))
    rs.create_authentication_profile(
        AuthenticationProfileName=kept, AuthenticationProfileContent=_profile_body("kept")
    )
    ctx.on_cleanup(_drop_profile(rs, kept))

    before = rs.describe_authentication_profiles(AuthenticationProfileName=doomed)
    names = [p["AuthenticationProfileName"] for p in before["AuthenticationProfiles"]]
    assert names == [doomed], f"a live profile read by name returned {len(names)} profile(s)"

    deleted = rs.delete_authentication_profile(AuthenticationProfileName=doomed)
    assert deleted["AuthenticationProfileName"] == doomed, (
        "DeleteAuthenticationProfile did not echo the deleted profile's name"
    )

    got = _refusal(lambda: rs.describe_authentication_profiles(AuthenticationProfileName=doomed))
    want = (_GONE, _READ_GONE, 404)
    assert got == want, f"reading the deleted profile answered {got!r}, expected {want!r}"

    again = _refusal(lambda: rs.delete_authentication_profile(AuthenticationProfileName=doomed))
    want_delete = (_GONE, _DELETE_GONE, 404)
    assert again == want_delete, (
        f"deleting the profile twice answered {again!r}, expected {want_delete!r}"
    )

    sibling = rs.describe_authentication_profiles(AuthenticationProfileName=kept)
    profiles = sibling["AuthenticationProfiles"]
    assert len(profiles) == 1, f"the sibling profile read returned {len(profiles)} profile(s)"
    content = json.loads(profiles[0]["AuthenticationProfileContent"])
    assert content == {"AllowDBUserOverride": "1", "App_Name": "kept"}, (
        f"the sibling profile's content changed to {content!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
