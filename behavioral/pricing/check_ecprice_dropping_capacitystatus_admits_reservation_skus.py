"""ecprice-dropping-capacitystatus-admits-reservation-skus."""

from __future__ import annotations

import json
import sys
import time

from behavioral_harness import tags

CHECK = "ecprice-dropping-capacitystatus-admits-reservation-skus"
GROUP = "price-lookup"
SERVICES = ["pricing"]


@tags("axis:happy-path", "cap:c5", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Dropping `capacitystatus=Used` from the filter set admits two extra reservation SKUs.

    The field is load-bearing: without it, AllocatedCapacityReservation and UnusedCapacityReservation
    match beside Used, so a MaxResults=1 read could price an arbitrary one of the three.
    """
    pricing = _pricing(ctx)
    full = _price_filters("t3.micro", "Linux", ctx.region)
    loose = [f for f in full if f["Field"] != "capacitystatus"]
    assert len(loose) == len(full) - 1, f"capacitystatus is not in the filter set {full!r}"
    got = _products(pricing, loose)
    statuses = sorted(p["product"]["attributes"]["capacitystatus"] for p in got)
    assert statuses == ["AllocatedCapacityReservation", "UnusedCapacityReservation", "Used"], (
        f"without capacitystatus the lookup matched capacity statuses {statuses!r}"
    )
    used = _one_product(pricing, full)
    match = [p["product"]["sku"] for p in got
             if p["product"]["attributes"]["capacitystatus"] == "Used"]
    assert match == [used["product"]["sku"]], (
        f"the Used SKU in the loose result is {match!r}, the strict lookup's is "
        f"{used['product']['sku']!r}"
    )


#: The Price List Query API is served from us-east-1 (and two other regions), never from most of the
#: regions a lease runs in, so the pricing client is pinned there whatever ctx.region is.
_PRICING_REGION = "us-east-1"

#: The `location` attribute the price filter keys on, per region code. Region display names are
#: stable global identifiers, unlike AZ names.
_LOCATION = {
    "us-east-1": "US East (N. Virginia)",
    "us-east-2": "US East (Ohio)",
    "us-west-1": "US West (N. California)",
    "us-west-2": "US West (Oregon)",
    "eu-west-1": "EU (Ireland)",
    "eu-central-1": "EU (Frankfurt)",
}

#: The price filter set minus the three per-lookup fields (instanceType, operatingSystem and the
#: region field): shared tenancy, no pre-installed software, used capacity, no license.
_FIXED_FILTERS = (
    ("tenancy", "Shared"),
    ("preInstalledSw", "NA"),
    ("capacitystatus", "Used"),
    ("licenseModel", "No License required"),
)


def _pricing(ctx):
    return ctx.client("pricing", region=_PRICING_REGION)


def _filters(**fields) -> list[dict]:
    return [{"Type": "TERM_MATCH", "Field": k, "Value": v} for k, v in fields.items()]


def _price_filters(itype: str, os_name: str, region: str, *, by: str = "location") -> list[dict]:
    """The price lookup's seven TERM_MATCH filters, keyed on `location` or on `regionCode`."""
    assert region in _LOCATION, f"no pricing location name recorded for region {region!r}"
    region_field = {"location": _LOCATION[region]} if by == "location" else {"regionCode": region}
    return _filters(instanceType=itype, operatingSystem=os_name, **region_field,
                    **dict(_FIXED_FILTERS))


def _products(pricing, filters: list[dict], max_results: int = 100) -> list[dict]:
    """Every product matching `filters`, paginated, each PriceList entry parsed."""
    out: list[dict] = []
    kw = {"ServiceCode": "AmazonEC2", "Filters": filters, "MaxResults": max_results}
    while True:
        resp = pricing.get_products(**kw)
        out.extend(json.loads(p) for p in resp["PriceList"])
        if not resp.get("NextToken"):
            return out
        kw["NextToken"] = resp["NextToken"]


def _one_product(pricing, filters: list[dict], max_results: int = 100) -> dict:
    """The single product `filters` identify, asserting it is exactly one."""
    got = _products(pricing, filters, max_results)
    skus = [p["product"]["sku"] for p in got]
    assert len(got) == 1, f"the filter set {filters!r} matched {len(got)} SKUs: {skus!r}"
    return got[0]


def _on_demand_usd(product: dict) -> float:
    """The single OnDemand hourly USD rate of one product, asserting the shape it is read from."""
    terms = list(product["terms"]["OnDemand"].values())
    assert len(terms) == 1, f"expected one OnDemand term, got {len(terms)}: {terms!r}"
    dims = list(terms[0]["priceDimensions"].values())
    assert len(dims) == 1, f"expected one price dimension, got {len(dims)}: {dims!r}"
    assert dims[0]["unit"] == "Hrs", f"the on-demand dimension is priced per {dims[0]['unit']!r}"
    return float(dims[0]["pricePerUnit"]["USD"])


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=2.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _error_code(fn) -> str:
    """The AWS error code fn() raises; raises itself when the call SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
