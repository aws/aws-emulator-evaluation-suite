"""website-url-over-256-rejected-contact-unchanged."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'website-url-over-256-rejected-contact-unchanged'
GROUP = 'validation'
SERVICES = ['account']

_PHONE_PATTERN = r"^[+][\s0-9()-]+$"


def _contact(**changes: str) -> dict:
    """A complete US contact, with ``changes`` applied."""
    base = {
        "FullName": "Jane Doe", "AddressLine1": "123 Any Street", "City": "Exampleville",
        "StateOrRegion": "WA", "PostalCode": "98109", "CountryCode": "US",
        "PhoneNumber": "+1 206 555 0158",
    }
    base.update(changes)
    return base


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, since it would store a contact."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected PutContactInformation to be refused, but it succeeded: {result!r}")


def _stored(acct) -> tuple:
    """What GetContactInformation answers: the record, or the refusal code and message."""
    try:
        return ("record", acct.get_contact_information()["ContactInformation"])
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
    """A WebsiteUrl of 257 characters is refused with ValidationException while one of 256 passes the
    length rule, and the refused writes leave the stored contact information as it was.

    Reference: https://docs.aws.amazon.com/accounts/latest/APIReference/API_ContactInformation.html
    """
    acct = ctx.client("account")
    before = _stored(acct)

    at_limit = "https://www.example.net/catalog/" + "z" * 224
    bad_phone = "+1 front desk"
    assert len(at_limit) == 256, f"the at-limit URL has {len(at_limit)} characters"
    got = _refusal(lambda: acct.put_contact_information(
        ContactInformation=_contact(WebsiteUrl=at_limit, PhoneNumber=bad_phone)
    ))
    want = ("ValidationException",
            f'[ECMA 262 regex "{_PHONE_PATTERN}" does not match input string "{bad_phone}"]')
    assert got == want, (
        f"a 256-character WebsiteUrl beside a malformed PhoneNumber was refused as {got!r}, "
        f"expected only the PhoneNumber pattern refusal {want!r}"
    )

    over = at_limit + "z"
    got = _refusal(lambda: acct.put_contact_information(ContactInformation=_contact(WebsiteUrl=over)))
    want = ("ValidationException",
            f'[string "{over}" is too long (length: 257, maximum allowed: 256)]')
    assert got == want, f"a 257-character WebsiteUrl was refused as {got!r}, expected {want!r}"

    after = _stored(acct)
    assert after == before, f"GetContactInformation changed across refused writes: {_change(before, after)}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
