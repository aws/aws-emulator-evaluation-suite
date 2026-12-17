"""authentication-profile-name-over-63-characters-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "authentication-profile-name-over-63-characters-rejected"
GROUP = "authentication-profile"
SERVICES = ["redshift"]

_LIMIT = 63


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


def _create_refused(ctx, rs, name: str, content: str) -> tuple[str, str]:
    """The (code, message) refusing a create of ``name``; a success is cleaned up and raises."""
    try:
        result = rs.create_authentication_profile(
            AuthenticationProfileName=name, AuthenticationProfileContent=content
        )
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    ctx.on_cleanup(_teardown(
        lambda: rs.delete_authentication_profile(AuthenticationProfileName=name),
        "AuthenticationProfileNotFoundFault",
    ))
    raise AssertionError(f"expected a refusal, but the create succeeded: {result!r}")


def _padded(base: str, length: int) -> str:
    assert len(base) <= length, f"base name is already {len(base)} characters"
    return base + "x" * (length - len(base))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A profile name of 63 characters is accepted and one of 64 is refused, with no profile
    stored under the longer name.
    """
    rs = ctx.client("redshift")
    base = ctx.unique_name("sim2real-rs-aplen-")
    at_limit = _padded(base, _LIMIT)
    over = _padded(base, _LIMIT + 1)
    content = json.dumps({"App_Name": "length-probe"})

    code, msg = _create_refused(ctx, rs, over, content)
    assert code == "ValidationError", (
        f"a {len(over)}-character name was refused with {code!r}: {msg!r}"
    )
    head = "1 validation error detected: Value '"
    tail = (
        "' at 'authenticationProfileName' failed to satisfy constraint: "
        f"Member must have length less than or equal to {_LIMIT}"
    )
    assert msg.startswith(head) and msg.endswith(tail), (
        f"the refusal said {msg!r}, expected {head!r} ... {tail!r}"
    )

    made = rs.create_authentication_profile(
        AuthenticationProfileName=at_limit, AuthenticationProfileContent=content
    )
    ctx.on_cleanup(_teardown(
        lambda: rs.delete_authentication_profile(AuthenticationProfileName=at_limit),
        "AuthenticationProfileNotFoundFault",
    ))
    assert made["AuthenticationProfileName"] == at_limit, (
        f"the {_LIMIT}-character create answered a name of {len(made['AuthenticationProfileName'])}"
    )

    listed = {
        p["AuthenticationProfileName"]
        for p in rs.describe_authentication_profiles()["AuthenticationProfiles"]
    }
    assert at_limit in listed and over not in listed, (
        f"own profiles listed: {_LIMIT}-character name {at_limit in listed}, "
        f"{_LIMIT + 1}-character name {over in listed}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
