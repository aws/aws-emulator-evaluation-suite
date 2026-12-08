"""disassociate-member-refused-while-macie-off."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "disassociate-member-refused-while-macie-off"
GROUP = "member-writes"
SERVICES = ["macie2"]

_OFF = (403, "AccessDeniedException", "Macie is not enabled")


def _answer(fn) -> tuple:
    """The (status, code, message) triple of the error ``fn`` raises; returning normally fails."""
    try:
        out = fn()
    except ClientError as exc:
        return (
            exc.response["ResponseMetadata"]["HTTPStatusCode"],
            exc.response["Error"].get("Code"),
            exc.response["Error"].get("Message"),
        )
    raise AssertionError(f"the call was accepted, though a refusal was expected: {out!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DisassociateMember rejects a malformed account id with a 400 and a well-formed one with 403
    while Macie is off, and neither call turns Macie on or creates a member to read back.
    """
    macie = ctx.client("macie2")

    listed = macie.list_invitations()
    assert isinstance(listed.get("invitations"), list), (
        f"ListInvitations answered without an invitations list: {listed!r}"
    )

    before = _answer(lambda: macie.get_macie_session())
    assert before == _OFF, f"GetMacieSession answered {before!r}, expected {_OFF!r}"

    bad = "1234567890"
    got = _answer(lambda: macie.disassociate_member(id=bad))
    want = (
        400,
        "ValidationException",
        f"1 validation error detected: Value '{bad}' at 'accountId' failed to satisfy constraint: "
        "Member must satisfy regular expression pattern: [0-9]{12}",
    )
    assert got == want, f"DisassociateMember with a 10-digit id answered {got!r}, expected {want!r}"

    got = _answer(lambda: macie.disassociate_member(id=ctx.account))
    assert got == _OFF, f"DisassociateMember of the caller's own id answered {got!r}, expected {_OFF!r}"

    member = _answer(lambda: macie.get_member(id=ctx.account))
    assert member == _OFF, f"GetMember after the refused disassociation answered {member!r}, expected {_OFF!r}"

    after = _answer(lambda: macie.get_macie_session())
    assert after == _OFF, f"GetMacieSession after the refused disassociation answered {after!r}, expected {_OFF!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
