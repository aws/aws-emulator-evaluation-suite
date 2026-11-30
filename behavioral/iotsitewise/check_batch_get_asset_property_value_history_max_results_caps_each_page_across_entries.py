"""batch-get-asset-property-value-history-max-results-caps-each-page-across-entries."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-asset-property-value-history-max-results-caps-each-page-across-entries"
GROUP = "data-plane"
SERVICES = ["iotsitewise"]

_PAGE = 2
_MAX_PAGES = 10


def _ready(read, section, wanted, budget_s=120.0):
    """Read until ``read()[section]['state']`` is ``wanted``; raise after the budget."""
    deadline = time.monotonic() + budget_s
    while True:
        state = read()[section]["state"]
        if state == wanted:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{section} held at {state!r}, never {wanted!r}")
        time.sleep(2)


def _erase(delete, read, budget_s=50.0):
    """Delete, then read until ResourceNotFoundException confirms it is gone."""
    try:
        delete()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("resource readable after delete")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """maxResults bounds the data points of a whole batch history page, summed over its entries,
    and following nextToken returns every entry's full history exactly once and in order.
    """
    sw = ctx.client("iotsitewise")
    model_id = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-bpage-model-"),
        assetModelProperties=[{"name": "Rpm", "dataType": "DOUBLE", "type": {"measurement": {}}}],
        tags={"sim2real": CHECK},
    )["assetModelId"]
    ctx.on_cleanup(lambda m=model_id: _erase(
        lambda: sw.delete_asset_model(assetModelId=m),
        lambda: sw.describe_asset_model(assetModelId=m)))
    _ready(lambda: sw.describe_asset_model(assetModelId=model_id), "assetModelStatus", "ACTIVE")
    prop_id = sw.describe_asset_model(assetModelId=model_id)["assetModelProperties"][0]["id"]

    asset_id = sw.create_asset(
        assetName=ctx.unique_name("sim2real-bpage-asset-"), assetModelId=model_id,
        tags={"sim2real": CHECK},
    )["assetId"]
    ctx.on_cleanup(lambda a=asset_id: _erase(
        lambda: sw.delete_asset(assetId=a), lambda: sw.describe_asset(assetId=a)))
    _ready(lambda: sw.describe_asset(assetId=asset_id), "assetStatus", "ACTIVE")

    t0 = int(time.time()) - 1500
    points = [(t0 + 10 * i, 1000.0 + 100 * i) for i in range(5)]
    put = sw.batch_put_asset_property_value(entries=[{
        "entryId": "rpm",
        "assetId": asset_id,
        "propertyId": prop_id,
        "propertyValues": [
            {"value": {"doubleValue": v}, "timestamp": {"timeInSeconds": t}, "quality": "GOOD"}
            for t, v in points
        ],
    }])
    assert put["errorEntries"] == [], f"ingest reported errors: {put['errorEntries']!r}"

    ident = {"assetId": asset_id, "propertyId": prop_id}
    # Ingested values become queryable asynchronously.
    deadline = time.monotonic() + 90
    while True:
        stored = sw.get_asset_property_value_history(
            **ident, startDate=t0 - 5, endDate=t0 + 45)["assetPropertyValueHistory"]
        if len(stored) == len(points) or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert len(stored) == len(points), f"history held {len(stored)} of {len(points)} points"

    entries = [
        {"entryId": "early", **ident, "startDate": t0 - 5, "endDate": t0 + 25},
        {"entryId": "late", **ident, "startDate": t0 + 25, "endDate": t0 + 45},
    ]
    collected = {"early": [], "late": []}
    token = None
    for _ in range(_MAX_PAGES):
        kwargs = {"entries": entries, "maxResults": _PAGE}
        if token:
            kwargs["nextToken"] = token
        page = sw.batch_get_asset_property_value_history(**kwargs)
        assert page["errorEntries"] == [], f"page reported errors: {page['errorEntries']!r}"
        on_page = 0
        for entry in page["successEntries"]:
            got = [(p["timestamp"]["timeInSeconds"], p["value"]["doubleValue"])
                   for p in entry["assetPropertyValueHistory"]]
            collected[entry["entryId"]].extend(got)
            on_page += len(got)
        assert on_page <= _PAGE, f"a page with maxResults={_PAGE} carried {on_page} data points"
        token = page.get("nextToken")
        if not token:
            break
    assert not token, f"history still had a nextToken after {_MAX_PAGES} pages"
    assert collected == {"early": points[:3], "late": points[3:]}, (
        f"paging returned {collected!r}, expected early={points[:3]!r} late={points[3:]!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
