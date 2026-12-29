"""price-list-file-url-follows-arn-and-file-format."""
from __future__ import annotations

import csv
import io
import json
import re
import ssl
import urllib.request
from datetime import datetime, timezone

from behavioral_harness import tags

CHECK = "price-list-file-url-follows-arn-and-file-format"
GROUP = "data-plane"
SERVICES = ["pricing"]

# The Price List Query API is served from a few Regions only; us-east-1 is one of them.
_QUERY_REGION = "us-east-1"
_SERVICE = "AWSQueueService"
_ARN = re.compile(r"arn:[A-Za-z0-9-]{1,62}:pricing:::price-list/[A-Za-z0-9+_/.-]{1,1023}")


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _price_list(pricing, region_code: str) -> dict:
    """The one current USD price list of the service for ``region_code``."""
    lists = pricing.list_price_lists(
        ServiceCode=_SERVICE,
        CurrencyCode="USD",
        EffectiveDate=datetime.now(timezone.utc),
        RegionCode=region_code,
    )["PriceLists"]
    assert len(lists) == 1, f"{region_code} returned {len(lists)} {_SERVICE} USD price lists"
    entry = lists[0]
    assert _ARN.fullmatch(entry["PriceListArn"]), f"unexpected ARN shape {entry['PriceListArn']!r}"
    assert entry["RegionCode"] == region_code, f"listed RegionCode {entry['RegionCode']!r}"
    assert {"json", "csv"} <= set(entry["FileFormats"]), f"file formats {entry['FileFormats']!r}"
    return entry


def _fetch(ctx, url: str) -> bytes:
    """GET the published file URL as the target published it."""
    assert not (problem := ctx.published_url_mismatch(url)), problem
    target, headers = ctx.endpoint_route(url)
    request = urllib.request.Request(target, headers=headers)
    with urllib.request.urlopen(request, timeout=120, context=_ssl_context(ctx.http_verify)) as r:
        return r.read()


def _csv_skus(raw: bytes) -> set:
    """SKUs of a price list CSV: metadata rows, then a header row whose first column is SKU."""
    rows = list(csv.reader(io.StringIO(raw.decode("utf-8-sig"))))
    header = next((i for i, row in enumerate(rows) if row and row[0] == "SKU"), None)
    assert header is not None, f"no SKU header row in the CSV; first rows {rows[:6]!r}"
    meta = {row[0]: row[1] for row in rows[:header] if len(row) >= 2}
    assert meta.get("OfferCode") == _SERVICE, f"CSV metadata OfferCode {meta.get('OfferCode')!r}"
    return {row[0] for row in rows[header + 1:] if row}


def _regions(products: dict) -> set:
    """The non-empty regionCode values of a price list file's products (transfer rows carry none)."""
    return {p["attributes"]["regionCode"] for p in products.values() if p["attributes"].get("regionCode")}


@tags("axis:happy-path", "cap:c5", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """GetPriceListFileUrl answers a URL per price list ARN and file format: the JSON and CSV files
    of one list hold the same SKUs, and another Region's list is a different file.

    Reference: https://docs.aws.amazon.com/aws-cost-management/latest/APIReference/API_pricing_GetPriceListFileUrl.html
    """
    pricing = ctx.client("pricing", region=_QUERY_REGION)
    east = _price_list(pricing, "us-east-1")
    west = _price_list(pricing, "us-west-2")
    assert east["PriceListArn"] != west["PriceListArn"], "two Regions listed the same price list ARN"

    def url(entry, fmt):
        return pricing.get_price_list_file_url(PriceListArn=entry["PriceListArn"], FileFormat=fmt)[
            "Url"
        ]

    east_json, east_csv, west_json = url(east, "json"), url(east, "csv"), url(west, "json")
    assert len({east_json, east_csv, west_json}) == 3, (
        f"distinct ARN/format pairs shared a URL: {[east_json, east_csv, west_json]!r}"
    )
    assert url(east, "json") == east_json, "the same ARN and format answered a different URL"

    east_doc = json.loads(_fetch(ctx, east_json))
    assert east_doc.get("offerCode") == _SERVICE, f"JSON offerCode {east_doc.get('offerCode')!r}"
    east_products = east_doc["products"]
    assert east_products, "the us-east-1 JSON price list holds no products"
    east_regions = _regions(east_products)
    assert east_regions == {"us-east-1"}, f"us-east-1 file products carry regions {east_regions!r}"

    csv_skus = _csv_skus(_fetch(ctx, east_csv))
    json_skus = set(east_products)
    assert csv_skus == json_skus, (
        f"CSV and JSON of one price list differ: {len(csv_skus)} vs {len(json_skus)} SKUs; "
        f"only in CSV {sorted(csv_skus - json_skus)[:5]!r}, only in JSON "
        f"{sorted(json_skus - csv_skus)[:5]!r}"
    )

    west_doc = json.loads(_fetch(ctx, west_json))
    west_regions = _regions(west_doc["products"])
    assert west_regions == {"us-west-2"}, f"us-west-2 file products carry regions {west_regions!r}"
    east_scoped = {k for k, p in east_products.items() if p["attributes"].get("regionCode")}
    west_scoped = {k for k, p in west_doc["products"].items() if p["attributes"].get("regionCode")}
    shared = east_scoped & west_scoped
    assert not shared, f"region-scoped SKUs appear in both Regions' files: {sorted(shared)[:5]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
