"""alternate-contact-title-over-fifty-rejected-contact-unchanged."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'alternate-contact-title-over-fifty-rejected-contact-unchanged'
GROUP = 'validation'
SERVICES = ['account']

_TYPE = "SECURITY"
_EMAIL_PATTERN = r"^[\s]*[\w+=.#|!&-]+@[\w.-]+\.[\w]+[\s]*$"


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, since it would store a contact."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected PutAlternateContact to be refused, but it succeeded: {result!r}")


def _stored(acct) -> tuple:
    """What GetAlternateContact answers for the type: the record, or the refusal code and message."""
    try:
        return ("record", acct.get_alternate_contact(AlternateContactType=_TYPE)["AlternateContact"])
    except ClientError as exc:
        return ("refused", exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))


def _change(before: tuple, after: tuple) -> str:
    """Which part of the answer moved, naming record fields rather than their values."""
    if before[0] != after[0] or before[0] != "record":
        return f"{before[0]!r} {before[1:] if before[0] != 'record' else ''} -> {after[0]!r}"
    keys = set(before[1]) | set(after[1])
    return f"fields {sorted(k for k in keys if before[1].get(k) != after[1].get(k))}"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control",
      "resource:account-singleton:account-contacts")
def run(ctx) -> None:
    """A 51-character Title is refused with ValidationException while a 50-character one passes the
    length rule, and the refused writes leave the stored security contact exactly as it was.

    Reference: https://docs.aws.amazon.com/accounts/latest/APIReference/API_PutAlternateContact.html
    """
    acct = ctx.client("account")
    before = _stored(acct)

    at_limit = "Director of Security Operations " + "w" * 18
    bad_email = "secops.example.org"
    assert len(at_limit) == 50, f"the at-limit title has {len(at_limit)} characters"
    got = _refusal(lambda: acct.put_alternate_contact(
        AlternateContactType=_TYPE, Name="Paulo Santos", Title=at_limit,
        EmailAddress=bad_email, PhoneNumber="+1 206 555 0133",
    ))
    want = ("ValidationException",
            f'[ECMA 262 regex "{_EMAIL_PATTERN}" does not match input string "{bad_email}"]')
    assert got == want, (
        f"a 50-character Title beside a malformed EmailAddress was refused as {got!r}, "
        f"expected only the EmailAddress pattern refusal {want!r}"
    )

    over = at_limit + "w"
    got = _refusal(lambda: acct.put_alternate_contact(
        AlternateContactType=_TYPE, Name="Paulo Santos", Title=over,
        EmailAddress="secops@example.org", PhoneNumber="+1 206 555 0133",
    ))
    want = ("ValidationException",
            f'[string "{over}" is too long (length: 51, maximum allowed: 50)]')
    assert got == want, f"a 51-character Title was refused as {got!r}, expected {want!r}"

    after = _stored(acct)
    assert after == before, (
        f"GetAlternateContact for {_TYPE} changed across refused writes: {_change(before, after)}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
