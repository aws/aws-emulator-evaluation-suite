"""get-campaign-template-uppercase-identifier-rejected."""
from __future__ import annotations

import secrets
import string

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-campaign-template-uppercase-identifier-rejected"
GROUP = "overly-permissive"
SERVICES = ["partnercentral-marketing"]

_SUFFIX_ALPHABET = string.digits + string.ascii_lowercase
# A Catalog outside the AWS | Sandbox enum: the control draws a refusal naming that member alone.
_OFF_ENUM_CATALOG = "sandbox"
_ENUM_HEAD = (
    "1 validation error detected: Value at 'Catalog' failed to satisfy constraint: "
    "Member must satisfy enum value set: "
)


def _marketing(ctx):
    """The campaign API is served from us-east-1 only, so the client pins that Region."""
    return ctx.client("partnercentral-marketing", region="us-east-1")


def _refusal(fn):
    """(Code, Message) of the refusal ``fn`` draws; an accepted call fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused, yet it was accepted: {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A campaign template id is tmpl- plus 13 lowercase letters or digits: beside an off-enum
    Catalog the lowercase id draws one validation error naming Catalog alone, and the same id
    upper-cased with a valid Catalog is refused with the exact pattern ValidationException.
    """
    marketing = _marketing(ctx)
    suffix = "".join(secrets.choice(_SUFFIX_ALPHABET) for _ in range(12)) + "a"
    lowercase_id = f"tmpl-{suffix}"
    uppercase_id = f"tmpl-{suffix.upper()}"
    assert len(lowercase_id) == 18 == len(uppercase_id), (lowercase_id, uppercase_id)

    control = _refusal(
        lambda: marketing.get_campaign_template(
            Catalog=_OFF_ENUM_CATALOG, Identifier=lowercase_id
        )
    )
    code, message = control
    head, _, values = message.partition("[")
    assert code == "ValidationException", f"the off-enum Catalog drew {control!r}"
    assert head == _ENUM_HEAD, (
        f"a lowercase template id beside an off-enum Catalog drew {message!r}: "
        "only Catalog may fail validation"
    )
    # The enum values are compared as a set: their listed order is not documented.
    assert values.endswith("]"), message
    assert set(values[:-1].split(", ")) == {"AWS", "Sandbox"}, message

    refused = _refusal(
        lambda: marketing.get_campaign_template(Catalog="Sandbox", Identifier=uppercase_id)
    )
    expected = (
        "ValidationException",
        "1 validation error detected: Value at 'Identifier' failed to satisfy constraint: "
        "Member must satisfy regular expression pattern: tmpl-[0-9a-z]{13}",
    )
    assert refused == expected, f"an upper-case template id drew {refused!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
