"""list-price-lists-without-region-code-holds-every-regional-list."""
from __future__ import annotations

from datetime import datetime, timezone

from behavioral_harness import tags

CHECK = "list-price-lists-without-region-code-holds-every-regional-list"
GROUP = "price-list-files"
SERVICES = ["pricing"]

# The Price List Query API has endpoints only in a few Regions; us-east-1 is one of them.
_PRICE_LIST_REGION = "us-east-1"
_REGIONS = ("us-east-1", "eu-central-1", "ap-south-1")


def _all_pages(pricing, ctx, **query) -> list[dict]:
    """Every PriceLists entry for the query, following NextToken to the end."""
    found: list[dict] = []
    token = None
    while True:
        request = dict(query, MaxResults=100)
        if token:
            request["NextToken"] = token
        page = pricing.list_price_lists(**request)
        found.extend(page["PriceLists"])
        token = page.get("NextToken")
        if not token:
            return found
        left = ctx.time_left()
        left = 900.0 if left is None else left
        assert left > 30, f"ListPriceLists still paging after {len(found)} entries"


@tags("axis:happy-path", "cap:c5", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListPriceLists with no RegionCode returns the price lists of all Regions: for each sampled
    Region, its entries in the unfiltered answer are exactly what a RegionCode request returns.

    Reference: https://docs.aws.amazon.com/aws-cost-management/latest/APIReference/API_pricing_ListPriceLists.html
    """
    pricing = ctx.client("pricing", region=_PRICE_LIST_REGION)
    # One effective date for every request, so all answers describe the same moment.
    when = datetime.now(timezone.utc)
    query = {"ServiceCode": "AmazonEC2", "EffectiveDate": when, "CurrencyCode": "USD"}

    unfiltered = _all_pages(pricing, ctx, **query)
    arns = [pl["PriceListArn"] for pl in unfiltered]
    assert len(arns) == len(set(arns)), f"{len(arns) - len(set(arns))} ARNs repeated across pages"
    regions_seen = {pl["RegionCode"] for pl in unfiltered}
    absent = [r for r in _REGIONS if r not in regions_seen]
    assert not absent, f"the unfiltered answer covers {len(regions_seen)} Regions but not {absent!r}"

    for region in _REGIONS:
        filtered = _all_pages(pricing, ctx, RegionCode=region, **query)
        assert filtered, f"RegionCode={region!r} returned no price list"
        wrong = sorted({pl["RegionCode"] for pl in filtered} - {region})
        assert not wrong, f"RegionCode={region!r} returned entries for {wrong!r}"
        want = {pl["PriceListArn"] for pl in unfiltered if pl["RegionCode"] == region}
        got = {pl["PriceListArn"] for pl in filtered}
        assert got == want, (
            f"{region}: {len(got - want)} filtered ARNs not in the unfiltered answer, "
            f"{len(want - got)} unfiltered ARNs missing from the filtered one"
        )
        currencies = {pl["CurrencyCode"] for pl in filtered}
        assert currencies == {"USD"}, f"{region}: currencies {sorted(currencies)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
