"""alternate-contact-unknown-type-denied."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'alternate-contact-unknown-type-denied'
GROUP = 'contacts'
SERVICES = ['account']

_UNKNOWN_TYPE = "MARKETING"


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags(
    "axis:rejection", "cap:c1", "concern:negative-classes", "plane:control",
    "resource:account-singleton:account-contacts",
)
def run(ctx) -> None:
    """An alternate contact type outside BILLING, OPERATIONS and SECURITY is refused at
    authorization as an invalid contact type, by the delete, the read and the write alike.
    """
    acct = ctx.client("account")
    caller = ctx.client("sts").get_caller_identity()["Arn"]

    # A listed type passes the type check: it answers the contact, or that none is set.
    try:
        listed = acct.get_alternate_contact(AlternateContactType="SECURITY")["AlternateContact"]
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
        assert got == (
            "ResourceNotFoundException", "No contact of the inputted alternate contact type found."
        ), f"reading the SECURITY contact was refused with {got!r}"
    else:
        assert listed["AlternateContactType"] == "SECURITY", (
            f"the SECURITY read answered type {listed['AlternateContactType']!r}"
        )

    for op, call in (
        ("DeleteAlternateContact", lambda: acct.delete_alternate_contact(
            AlternateContactType=_UNKNOWN_TYPE)),
        ("GetAlternateContact", lambda: acct.get_alternate_contact(
            AlternateContactType=_UNKNOWN_TYPE)),
        ("PutAlternateContact", lambda: acct.put_alternate_contact(
            AlternateContactType=_UNKNOWN_TYPE, Name="Martha Rivera", Title="Outreach Lead",
            EmailAddress="outreach@example.com", PhoneNumber="+14085550144")),
    ):
        got = _refusal(call)
        expected = (
            "AccessDeniedException",
            f"User: {caller} is not authorized to perform: account:{op} "
            "(You specified an invalid Alternate Contact type.)",
        )
        assert got == expected, f"{op} with type {_UNKNOWN_TYPE!r} was refused with {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
