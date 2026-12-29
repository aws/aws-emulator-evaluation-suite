"""redeem-credits-promo-code-length-bounds-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'redeem-credits-promo-code-length-bounds-rejected'
GROUP = 'validation'
SERVICES = ['billing']


def _refusal(fn) -> dict:
    """The error response ``fn`` raises; an unexpected success raises, quoting the answer."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response
    raise AssertionError(f"expected the redemption to be refused, but it succeeded: {result!r}")


def _length_message(bound: str, limit: int) -> str:
    return (
        "1 validation error detected: Value at 'promoCode' failed to satisfy constraint: "
        f"Member must have length {bound} {limit}"
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A 256-character promotion code passes length validation and is refused as no promotion,
    while 257 characters and an empty code are refused by the length constraint itself.
    """
    billing = ctx.client("billing")
    raw = ctx.client("billing", config=Config(parameter_validation=False))
    code = "PROBECODE" + "Z" * 247
    assert len(code) == 256, f"at-limit code has {len(code)} characters"

    at_limit = _refusal(lambda: billing.redeem_credits(promoCode=code))
    err = at_limit["Error"]
    assert err["Code"] == "ValidationException", f"256-character code gave {err['Code']!r}"
    msg = err["Message"]
    assert "Redemption was unsuccessful" in msg, f"256-character code message was {msg!r}"
    assert "Member must have length" not in msg, (
        f"256-character code was refused by the length constraint: {msg!r}"
    )
    fields = at_limit.get("fieldList")
    assert fields == [{"message": "Invalid promotion code", "name": "promoCode"}], (
        f"256-character code fieldList was {fields!r}"
    )
    assert at_limit.get("reason") == "fieldValidationFailed", (
        f"256 reason was {at_limit.get('reason')!r}"
    )

    over = _refusal(lambda: billing.redeem_credits(promoCode=code + "Z"))
    err = over["Error"]
    assert err["Code"] == "ValidationException", f"257-character code gave {err['Code']!r}"
    assert err["Message"] == _length_message("less than or equal to", 256), (
        f"257-character code message was {err['Message']!r}"
    )
    assert over.get("reason") == "fieldValidationFailed", f"257 reason was {over.get('reason')!r}"

    empty = _refusal(lambda: raw.redeem_credits(promoCode=""))
    err = empty["Error"]
    assert err["Code"] == "ValidationException", f"empty code gave {err['Code']!r}"
    assert err["Message"] == _length_message("greater than or equal to", 1), (
        f"empty code message was {err['Message']!r}"
    )
    assert empty.get("reason") == "fieldValidationFailed", f"empty reason was {empty.get('reason')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
