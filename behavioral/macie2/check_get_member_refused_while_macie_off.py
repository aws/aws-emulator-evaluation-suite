"""get-member-refused-while-macie-off."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-member-refused-while-macie-off"
GROUP = "member-reads"
SERVICES = ["macie2"]

_OFF = (403, "AccessDeniedException", "Macie is not enabled")


def _refusal(fn) -> tuple:
    """(HTTP status, code, message) of the refusal ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return (exc.response["ResponseMetadata"]["HTTPStatusCode"], err.get("Code"), err.get("Message"))
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _pattern_refusal(value: str) -> tuple:
    return (
        400,
        "ValidationException",
        f"1 validation error detected: Value '{value}' at 'accountId' failed to satisfy constraint: "
        "Member must satisfy regular expression pattern: [0-9]{12}",
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetMember validates the account id before anything else, then refuses a well-formed id with
    403 while the caller's Macie session is off; invitation reads keep answering meanwhile.
    """
    macie = ctx.client("macie2")

    counted = macie.get_invitations_count()
    assert isinstance(counted.get("invitationsCount"), int), (
        f"GetInvitationsCount answered without an integer count: {counted!r}"
    )

    session = _refusal(lambda: macie.get_macie_session())
    assert session == _OFF, f"GetMacieSession answered {session!r}, expected {_OFF!r}"

    short_id = "12345678901"
    got = _refusal(lambda: macie.get_member(id=short_id))
    assert got == _pattern_refusal(short_id), (
        f"GetMember with an 11-digit id answered {got!r}, expected {_pattern_refusal(short_id)!r}"
    )

    lettered = "12345678901a"
    got = _refusal(lambda: macie.get_member(id=lettered))
    assert got == _pattern_refusal(lettered), (
        f"GetMember with a non-digit id answered {got!r}, expected {_pattern_refusal(lettered)!r}"
    )

    got = _refusal(lambda: macie.get_member(id=ctx.account))
    assert got == _OFF, f"GetMember for the caller's own id answered {got!r}, expected {_OFF!r}"

    after = _refusal(lambda: macie.get_macie_session())
    assert after == _OFF, f"GetMacieSession after the member reads answered {after!r}, expected {_OFF!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
