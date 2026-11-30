"""revenue-attribution-unknown-id-not-found-and-malformed-id-rejected."""
from __future__ import annotations

import uuid

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "revenue-attribution-unknown-id-not-found-and-malformed-id-rejected"
GROUP = "negative-classes"
SERVICES = ["partnercentral-revenue-measurement"]

# Partner Central revenue measurement is served from us-east-1.
_REGION = "us-east-1"
_CATALOG = "Sandbox"
_MALFORMED = "ra-NOT-VALID-ID"
_ID_PATTERN = (
    "(arn:[a-z-]+:partnercentral:[a-z0-9-]+:[0-9]{12}:catalog/[a-zA-Z]+/revenue-attribution/"
    "ra-[a-z0-9]{13}|ra-[a-z0-9]{13})"
)


def _suffix() -> str:
    """Thirteen lowercase hexadecimal characters, the form the id pattern allows."""
    return uuid.uuid4().hex[:13]


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the refused call; an accepted one fails the check."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message") or ""
    raise AssertionError(f"the call was expected to be refused, it returned {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Every read and update addressed to a well-formed revenue attribution id that does not exist
    answers ResourceNotFoundException naming the id, while a malformed id is refused with
    ValidationException naming both constraints it fails, in either order."""
    pc = ctx.client("partnercentral-revenue-measurement", region=_REGION)
    raw = ctx.client("partnercentral-revenue-measurement", region=_REGION,
                     config=Config(parameter_validation=False))
    missing = "ra-" + _suffix()
    alloc = "alloc-" + _suffix()
    not_found = f"We couldn't find revenue attribution '{missing}'. Verify the ID and try again."

    for what, call, message in (
        ("GetRevenueAttribution", lambda: pc.get_revenue_attribution(Catalog=_CATALOG, Identifier=missing),
         not_found),
        ("ListRevenueAttributions",
         lambda: pc.list_revenue_attributions(Catalog=_CATALOG, Identifiers=[missing]),
         f"Revenue attribution {missing} doesn't exist. Verify the ID and try again."),
        ("ListRevenueAttributionAllocations",
         lambda: pc.list_revenue_attribution_allocations(Catalog=_CATALOG, RevenueAttributionIdentifier=missing),
         not_found),
        ("GetRevenueAttributionAllocation",
         lambda: pc.get_revenue_attribution_allocation(
             Catalog=_CATALOG, RevenueAttributionIdentifier=missing, RevenueAttributionAllocationId=alloc),
         not_found),
        ("UpdateRevenueAttribution",
         lambda: pc.update_revenue_attribution(
             Catalog=_CATALOG, Identifier=missing, Revision="1",
             ClientToken=ctx.unique_name("sim2real-behav-tok-"), Description="updated description"),
         not_found),
    ):
        got = _refusal(call)
        assert got == ("ResourceNotFoundException", message), f"{what} on an unknown id answered {got!r}"

    code, message = _refusal(lambda: raw.get_revenue_attribution(Catalog=_CATALOG, Identifier=_MALFORMED))
    assert code == "ValidationException", f"a malformed id answered {code!r}: {message!r}"
    head = "2 validation errors detected: "
    assert message.startswith(head), f"a malformed id answered {message!r}"
    # AWS does not fix the order of the two failed constraints.
    assert set(message[len(head):].split("; ")) == {
        f"Value '{_MALFORMED}' at 'identifier' failed to satisfy constraint: Member must satisfy regular "
        f"expression pattern: {_ID_PATTERN}",
        f"Value '{_MALFORMED}' at 'identifier' failed to satisfy constraint: Member must have length "
        "greater than or equal to 16",
    }, f"a malformed id answered {message!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
