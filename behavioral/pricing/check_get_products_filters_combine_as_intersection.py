"""get-products-filters-combine-as-intersection."""
from __future__ import annotations

import json

from behavioral_harness import tags

CHECK = "get-products-filters-combine-as-intersection"
GROUP = "filtering"
SERVICES = ["pricing"]

# The Price List Query API is served from us-east-1, eu-central-1 and ap-south-1 only.
_QUERY_REGION = "us-east-1"
_SERVICE = "AmazonSNS"
_REGION_TERM = {"Type": "TERM_MATCH", "Field": "regionCode", "Value": "us-east-1"}
_FAMILY_TERM = {"Type": "TERM_MATCH", "Field": "productFamily", "Value": "Message Delivery"}
_OTHER_REGION_TERM = {"Type": "TERM_MATCH", "Field": "regionCode", "Value": "us-west-2"}


def _skus(pricing, filters, ctx) -> dict:
    """Every product GetProducts returns for ``filters``, keyed by SKU, read to the last page."""
    found, token = {}, None
    while True:
        left = ctx.time_left()
        left = 900.0 if left is None else left
        if left < 30:
            raise AssertionError(f"ran out of time paging GetProducts for {filters!r}")
        page = pricing.get_products(
            ServiceCode=_SERVICE, Filters=filters, MaxResults=100,
            **({"NextToken": token} if token else {}),
        )
        for doc in page["PriceList"]:
            product = json.loads(doc)["product"]
            found[product["sku"]] = product
        token = page.get("NextToken")
        if not token:
            return found


@tags("axis:happy-path", "cap:c5", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetProducts returns only products matching every filter: two filters together yield exactly
    the intersection of what each yields alone, and two contradictory filters yield nothing.

    Reference: https://docs.aws.amazon.com/aws-cost-management/latest/APIReference/API_pricing_GetProducts.html
    """
    pricing = ctx.client("pricing", region=_QUERY_REGION)

    by_region = _skus(pricing, [_REGION_TERM], ctx)
    by_family = _skus(pricing, [_FAMILY_TERM], ctx)
    both = _skus(pricing, [_REGION_TERM, _FAMILY_TERM], ctx)

    assert by_region, f"no {_SERVICE} product carries regionCode us-east-1"
    assert by_family, f"no {_SERVICE} product carries productFamily 'Message Delivery'"
    expected = set(by_region) & set(by_family)
    assert expected, "the two single-filter result sets share no SKU"
    assert set(both) == expected, (
        f"combined filters returned {len(both)} SKUs; the intersection holds {len(expected)}: "
        f"extra {sorted(set(both) - expected)[:5]!r}, missing {sorted(expected - set(both))[:5]!r}"
    )
    assert set(both) < set(by_region) and set(both) < set(by_family), (
        f"the combined filter narrowed neither side: {len(both)} vs {len(by_region)} by region "
        f"and {len(by_family)} by family"
    )
    for sku, product in both.items():
        got = (product["attributes"].get("regionCode"), product.get("productFamily"))
        assert got == ("us-east-1", "Message Delivery"), f"SKU {sku} carries {got!r}"

    other = _skus(pricing, [_OTHER_REGION_TERM], ctx)
    assert other, f"no {_SERVICE} product carries regionCode us-west-2"
    contradictory = _skus(pricing, [_REGION_TERM, _OTHER_REGION_TERM], ctx)
    assert contradictory == {}, (
        f"filters on two different regionCode values matched {len(contradictory)} SKUs, expected none"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
