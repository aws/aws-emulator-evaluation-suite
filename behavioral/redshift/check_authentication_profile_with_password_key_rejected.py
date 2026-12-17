"""authentication-profile-with-password-key-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "authentication-profile-with-password-key-rejected"
GROUP = "authentication-profile"
SERVICES = ["redshift"]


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
    """A profile whose content stores a Password option is refused and never created, while the
    same content without that key is accepted under the same name.
    """
    rs = ctx.client("redshift")
    name = ctx.unique_name("sim2real-rs-appwd-")
    allowed = {"App_Name": "bi-dashboard", "DbUser": "report_reader"}
    refused = dict(allowed, Password="placeholder-not-stored")

    ctx.on_cleanup(_teardown(
        lambda: rs.delete_authentication_profile(AuthenticationProfileName=name),
        "AuthenticationProfileNotFoundFault",
    ))
    code, msg = _refusal(lambda: rs.create_authentication_profile(
        AuthenticationProfileName=name, AuthenticationProfileContent=json.dumps(refused)
    ))
    assert code == "InvalidAuthenticationProfileRequestFault", (
        f"content holding a Password key was refused with {code!r}: {msg!r}"
    )
    want = (
        "This authentication profile contains sensitive data fields: [Password]. "
        "Please remove all of them and try again."
    )
    assert msg == want, f"the refusal said {msg!r}, expected {want!r}"

    gone = _refusal(lambda: rs.describe_authentication_profiles(AuthenticationProfileName=name))
    assert gone == (
        "AuthenticationProfileNotFoundFault",
        "The authentication profile does not exist. Check the name of the authentication profile "
        "and try the operation again.",
    ), f"reading the refused profile answered {gone!r}"

    made = rs.create_authentication_profile(
        AuthenticationProfileName=name, AuthenticationProfileContent=json.dumps(allowed)
    )
    assert made["AuthenticationProfileName"] == name, (
        f"the control create answered name {made['AuthenticationProfileName']!r}"
    )
    stored = rs.describe_authentication_profiles(AuthenticationProfileName=name)[
        "AuthenticationProfiles"
    ]
    assert len(stored) == 1, f"a read of the control profile returned {len(stored)} profile(s)"
    content = json.loads(stored[0]["AuthenticationProfileContent"])
    assert content == allowed, f"the control profile stored {content!r}, expected {allowed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
