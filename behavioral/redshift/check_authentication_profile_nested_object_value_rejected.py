"""authentication-profile-nested-object-value-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "authentication-profile-nested-object-value-rejected"
GROUP = "authentication-profile"
SERVICES = ["redshift"]

_NOT_A_MAP = (
    "The profile map file doesn't contain valid content in JSON format. Edit the map file to add "
    "valid content in JSON format or specify another map file that contains valid content in JSON "
    "format. You can include a path to the file. Instead of a file, you can specify a JSON string."
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises, quoting it."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Profile content is a flat map of option names to strings: well-formed JSON whose one value
    is an object is refused and nothing is stored, while that value given as a string is accepted.
    """
    rs = ctx.client("redshift")
    name = ctx.unique_name("sim2real-rs-apnest-")
    nested = {"App_Name": "etl-runner", "sslmode": {"mode": "require"}}
    flat = {"App_Name": "etl-runner", "sslmode": "require"}

    ctx.on_cleanup(_teardown(
        lambda: rs.delete_authentication_profile(AuthenticationProfileName=name),
        "AuthenticationProfileNotFoundFault",
    ))
    code, msg = _refusal(lambda: rs.create_authentication_profile(
        AuthenticationProfileName=name, AuthenticationProfileContent=json.dumps(nested)
    ))
    assert (code, msg) == ("InvalidAuthenticationProfileRequestFault", _NOT_A_MAP), (
        f"content with an object-valued option was refused with {code!r}: {msg!r}"
    )

    gone = _refusal(lambda: rs.describe_authentication_profiles(AuthenticationProfileName=name))
    assert gone == (
        "AuthenticationProfileNotFoundFault",
        "The authentication profile does not exist. Check the name of the authentication profile "
        "and try the operation again.",
    ), (
        f"reading the refused profile answered {gone!r}"
    )

    made = rs.create_authentication_profile(
        AuthenticationProfileName=name, AuthenticationProfileContent=json.dumps(flat)
    )
    assert made["AuthenticationProfileName"] == name, (
        f"the control create answered name {made['AuthenticationProfileName']!r}"
    )
    stored = rs.describe_authentication_profiles(AuthenticationProfileName=name)[
        "AuthenticationProfiles"
    ]
    assert len(stored) == 1, f"a read of the control profile returned {len(stored)} profile(s)"
    content = json.loads(stored[0]["AuthenticationProfileContent"])
    assert content == flat, f"the control profile stored {content!r}, expected {flat!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
