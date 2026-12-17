"""inventory-related-resources-identifier-and-page-size-bounds-rejected."""
from __future__ import annotations

import hashlib

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'inventory-related-resources-identifier-and-page-size-bounds-rejected'
GROUP = 'inventory'
SERVICES = ['acm']

_PATTERN = (
    "Value at 'certificateIdentifier' failed to satisfy constraint: "
    "Member must satisfy regular expression pattern: [a-z0-9]{1,64}"
)
_LENGTH = (
    "Value at 'certificateIdentifier' failed to satisfy constraint: "
    "Member must have length less than or equal to 64"
)


def _page_size(bound: str) -> str:
    """The clause naming the MaxResults bound that was crossed."""
    return f"Value at 'maxResults' failed to satisfy constraint: Member must have value {bound}"


def _refusal_of(fn) -> tuple[str, str]:
    """(code, message) ``fn`` is refused with; an answered listing raises."""
    try:
        page = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"ListInventoryRelatedResources answered a page: {page!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListInventoryRelatedResources validates CertificateIdentifier as 1 to 64 lowercase letters or
    digits and MaxResults as 1 to 100, and one refusal lists every member that breaks its bound:
    MaxResults 1 and 100 and a 64-character lowercase identifier are never named in it.

    Reference: https://docs.aws.amazon.com/acm/latest/userguide/acm-inventory-search.html
    """
    # Client-side range checks are off so the out-of-range inputs reach the service.
    acm = ctx.client("acm", config=Config(parameter_validation=False))
    digest = hashlib.sha256(ctx.unique_name("sim2real-relres-").encode()).hexdigest()
    assert len(digest) == 64, f"a SHA-256 hex digest has {len(digest)} characters, expected 64"
    upper = digest.upper()

    def listing(identifier: str, **page):
        return lambda: acm.list_inventory_related_resources(CertificateIdentifier=identifier, **page)

    # In-bound page sizes beside an uppercase identifier: only the identifier is named.
    for page in ({"MaxResults": 1}, {"MaxResults": 100}, {}):
        got = _refusal_of(listing(upper, **page))
        assert got == ("ValidationException", f"1 validation error detected: {_PATTERN}"), (
            f"an uppercase identifier with {page!r} answered {got!r}, expected a refusal naming "
            "only the identifier pattern"
        )

    # A 64-character lowercase identifier beside out-of-bound page sizes: only MaxResults is named.
    for size, bound in ((101, "less than or equal to 100"), (0, "greater than or equal to 1")):
        got = _refusal_of(listing(digest, MaxResults=size))
        assert got == ("ValidationException", f"1 validation error detected: {_page_size(bound)}"), (
            f"a 64-character lowercase identifier with MaxResults {size} answered {got!r}, "
            "expected a refusal naming only MaxResults"
        )

    # Past 64 characters the identifier breaks both its pattern and its length bound.
    got = _refusal_of(listing(digest + "0"))
    assert got == ("ValidationException", f"2 validation errors detected: {_PATTERN}; {_LENGTH}"), (
        f"a 65-character identifier answered {got!r}, expected its pattern and length clauses"
    )

    # Both members broken at once: one refusal carries the identifier clause, then the page size.
    got = _refusal_of(listing(upper, MaxResults=0))
    assert got == ("ValidationException", (
        f"2 validation errors detected: {_PATTERN}; {_page_size('greater than or equal to 1')}"
    )), f"an uppercase identifier with MaxResults 0 answered {got!r}, expected both clauses"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
