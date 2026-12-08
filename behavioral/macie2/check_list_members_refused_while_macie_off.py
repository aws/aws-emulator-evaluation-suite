"""list-members-refused-while-macie-off."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-members-refused-while-macie-off"
GROUP = "member-reads"
SERVICES = ["macie2"]

_OFF = (403, "AccessDeniedException", "Macie is not enabled")


def _denial(call) -> tuple:
    """Status, code and message of the ClientError ``call`` raises; an accepted call fails here."""
    try:
        reply = call()
    except ClientError as exc:
        meta, err = exc.response["ResponseMetadata"], exc.response["Error"]
        return (meta["HTTPStatusCode"], err.get("Code"), err.get("Message"))
    raise AssertionError(f"ListMembers-style call was accepted instead of refused: {reply!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListMembers is refused with 403 for either onlyAssociated value while Macie is off, but a
    non-boolean onlyAssociated fails to parse with a 400 first; ListInvitations still answers.
    """
    macie = ctx.client("macie2")

    page = macie.list_invitations(maxResults=1)
    assert isinstance(page.get("invitations"), list), f"ListInvitations gave no invitations list: {page!r}"

    state = _denial(lambda: macie.get_macie_session())
    assert state == _OFF, f"GetMacieSession answered {state!r}, expected {_OFF!r}"

    for flag in ("true", "false"):
        got = _denial(lambda f=flag: macie.list_members(onlyAssociated=f))
        assert got == _OFF, f"ListMembers onlyAssociated={flag} answered {got!r}, expected {_OFF!r}"

    got = _denial(lambda: macie.list_members(maxResults=25))
    assert got == _OFF, f"ListMembers maxResults=25 answered {got!r}, expected {_OFF!r}"

    word = "sometimes"
    want = (400, "SerializationException", f"'{word}' can not be converted to Boolean")
    got = _denial(lambda: macie.list_members(onlyAssociated=word))
    assert got == want, f"ListMembers onlyAssociated={word} answered {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
