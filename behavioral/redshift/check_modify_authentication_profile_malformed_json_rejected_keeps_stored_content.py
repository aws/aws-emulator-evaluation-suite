"""modify-authentication-profile-malformed-json-rejected-keeps-stored-content."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "modify-authentication-profile-malformed-json-rejected-keeps-stored-content"
GROUP = "authentication-profiles"
SERVICES = ["redshift"]

_ABSENT = "AuthenticationProfileNotFoundFault"
_NOT_JSON = (
    "The profile map file doesn't contain valid content in JSON format. Edit the map file to add "
    "valid content in JSON format or specify another map file that contains valid content in JSON "
    "format. You can include a path to the file. Instead of a file, you can specify a JSON string."
)


def _refusal_of(call) -> tuple[int, str, str]:
    """(HTTP status, code, message) ``call`` is refused with; if it is accepted, raise."""
    try:
        reply = call()
    except ClientError as exc:
        return (
            exc.response["ResponseMetadata"]["HTTPStatusCode"],
            exc.response["Error"]["Code"],
            exc.response["Error"].get("Message", ""),
        )
    raise AssertionError(f"the modify was expected to be refused, it answered {reply!r}")


def _delete_profile(rs, name: str):
    def delete() -> None:
        try:
            rs.delete_authentication_profile(AuthenticationProfileName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != _ABSENT:
                raise
    return delete


def _stored(rs, name: str) -> dict:
    profiles = rs.describe_authentication_profiles(AuthenticationProfileName=name)[
        "AuthenticationProfiles"
    ]
    assert len(profiles) == 1, f"reading the profile by name returned {len(profiles)} profile(s)"
    return json.loads(profiles[0]["AuthenticationProfileContent"])


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ModifyAuthenticationProfile refuses content that is not JSON with 400
    InvalidAuthenticationProfileRequestFault and leaves the stored content as it was; the same
    modify with that content as well-formed JSON then replaces it.
    """
    rs = ctx.client("redshift")
    name = ctx.unique_name()
    original = {"AllowDBUserOverride": "1", "App_Name": "orders"}
    replacement = {"AllowDBUserOverride": "0", "App_Name": "billing"}
    well_formed = json.dumps(replacement)
    truncated = well_formed[:-1]

    rs.create_authentication_profile(
        AuthenticationProfileName=name, AuthenticationProfileContent=json.dumps(original)
    )
    ctx.on_cleanup(_delete_profile(rs, name))
    assert _stored(rs, name) == original, "the new profile did not read back its created content"

    got = _refusal_of(
        lambda: rs.modify_authentication_profile(
            AuthenticationProfileName=name, AuthenticationProfileContent=truncated
        )
    )
    want = (400, "InvalidAuthenticationProfileRequestFault", _NOT_JSON)
    assert got == want, f"modifying with truncated JSON answered {got!r}, expected {want!r}"

    after_refusal = _stored(rs, name)
    assert after_refusal == original, (
        f"the refused modify changed the stored content to {after_refusal!r}"
    )

    changed = rs.modify_authentication_profile(
        AuthenticationProfileName=name, AuthenticationProfileContent=well_formed
    )
    assert changed["AuthenticationProfileName"] == name, (
        "the accepted modify did not echo the profile's name"
    )
    assert json.loads(changed["AuthenticationProfileContent"]) == replacement, (
        "the accepted modify did not echo the replacement content"
    )
    final = _stored(rs, name)
    assert final == replacement, f"after the accepted modify the profile reads {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
