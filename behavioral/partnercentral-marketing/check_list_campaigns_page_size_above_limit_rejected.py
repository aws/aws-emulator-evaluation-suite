"""list-campaigns-page-size-above-limit-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-campaigns-page-size-above-limit-rejected"
GROUP = "overly-permissive"
SERVICES = ["partnercentral-marketing"]

_PAGE_SIZE_CEILING = 100
# A well-formed ListCampaigns is answered, or refused only by the partner entitlement gate.
_PAST_VALIDATION = {"accepted", "AccessDeniedException"}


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


def _outcome(fn) -> str:
    """The error code ``fn`` draws, or the marker "accepted" when the request goes through."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "accepted"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListCampaigns takes a page size of at most 100: input validation does not refuse
    MaxResults=100, and MaxResults=101 is refused with the exact range ValidationException.
    """
    marketing = _marketing(ctx)

    at_ceiling = _outcome(
        lambda: marketing.list_campaigns(Catalog="Sandbox", MaxResults=_PAGE_SIZE_CEILING)
    )
    assert at_ceiling in _PAST_VALIDATION, (
        f"a page size of exactly {_PAGE_SIZE_CEILING} must not be refused by input validation, "
        f"got {at_ceiling!r}"
    )

    over = _refusal(
        lambda: marketing.list_campaigns(Catalog="Sandbox", MaxResults=_PAGE_SIZE_CEILING + 1)
    )
    expected = (
        "ValidationException",
        "1 validation error detected: Value at 'MaxResults' failed to satisfy constraint: "
        f"Member must have value less than or equal to {_PAGE_SIZE_CEILING}",
    )
    assert over == expected, f"a page size one past the ceiling drew {over!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
