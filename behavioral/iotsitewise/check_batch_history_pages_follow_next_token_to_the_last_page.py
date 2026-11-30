"""batch-history-pages-follow-next-token-to-the-last-page."""
from __future__ import annotations

import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-history-pages-follow-next-token-to-the-last-page"
GROUP = "data-plane"
SERVICES = ["iotsitewise"]

PAGE_POINTS = 3
READINGS = 5


def _gone_after(delete, describe, *, budget_s: float = 40.0) -> None:
    """Issue ``delete`` and read with ``describe`` until SiteWise answers not-found."""
    try:
        delete()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            describe()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"resource still readable {budget_s}s after its delete")
        time.sleep(2)


def _until_active(read, what: str, *, budget_s: float = 180.0) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        status = read()
        if status["state"] == "ACTIVE":
            return status
        if status["state"] == "FAILED":
            raise AssertionError(f"{what} ended FAILED: {status!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still {status['state']!r} after {budget_s}s")
        time.sleep(2)


def _stored(sw, asset_id, prop_id, start, end, want: int, *, budget_s: float = 90.0) -> list:
    """Poll the single-property history until ``want`` points are readable."""
    deadline = time.monotonic() + budget_s
    while True:
        got = sw.get_asset_property_value_history(
            assetId=asset_id, propertyId=prop_id, startDate=start, endDate=end
        )["assetPropertyValueHistory"]
        if len(got) >= want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"only {len(got)} of {want} ingested points became readable")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Paging a two-entry history read by nextToken returns every stored point once, in time order,
    never more points per page than maxResults, and the last page carries no nextToken.
    """
    sw = ctx.client("iotsitewise")

    model = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-pager-model-"),
        assetModelDescription="sim2real two-gauge model",
        assetModelProperties=[
            {"name": "gaugeNorth", "dataType": "DOUBLE", "type": {"measurement": {}}},
            {"name": "gaugeSouth", "dataType": "DOUBLE", "type": {"measurement": {}}},
        ],
        tags={"sim2real": CHECK},
    )
    model_id = model["assetModelId"]
    ctx.on_cleanup(lambda mid=model_id: _gone_after(
        lambda: sw.delete_asset_model(assetModelId=mid),
        lambda: sw.describe_asset_model(assetModelId=mid)))
    _until_active(lambda: sw.describe_asset_model(assetModelId=model_id)["assetModelStatus"],
                  "asset model")
    props = {p["name"]: p["id"] for p in
             sw.describe_asset_model(assetModelId=model_id)["assetModelProperties"]}

    asset = sw.create_asset(
        assetName=ctx.unique_name("sim2real-pager-asset-"),
        assetModelId=model_id,
        assetDescription="sim2real paged history asset",
        tags={"sim2real": CHECK},
    )
    asset_id = asset["assetId"]
    ctx.on_cleanup(lambda aid=asset_id: _gone_after(
        lambda: sw.delete_asset(assetId=aid),
        lambda: sw.describe_asset(assetId=aid)))
    _until_active(lambda: sw.describe_asset(assetId=asset_id)["assetStatus"], "asset")

    origin = int(time.time()) - 600
    written = {
        "north": [(origin + 20 * i, 10.0 + i) for i in range(READINGS)],
        "south": [(origin + 20 * i + 7, 50.5 - i) for i in range(READINGS)],
    }
    prop_of = {"north": props["gaugeNorth"], "south": props["gaugeSouth"]}
    put = sw.batch_put_asset_property_value(entries=[
        {
            "entryId": key,
            "assetId": asset_id,
            "propertyId": prop_of[key],
            # Submitted newest first, so time order has to come from the store.
            "propertyValues": [
                {"value": {"doubleValue": v}, "timestamp": {"timeInSeconds": t, "offsetInNanos": 0},
                 "quality": "GOOD"}
                for t, v in reversed(points)
            ],
        }
        for key, points in written.items()
    ])
    assert put["errorEntries"] == [], f"ingest refused entries: {put['errorEntries']!r}"

    start = datetime.fromtimestamp(origin - 60, tz=timezone.utc)
    end = datetime.fromtimestamp(origin + 300, tz=timezone.utc)
    for key in written:
        _stored(sw, asset_id, prop_of[key], start, end, READINGS)

    request = {
        "entries": [
            {"entryId": key, "assetId": asset_id, "propertyId": prop_of[key],
             "startDate": start, "endDate": end, "timeOrdering": "ASCENDING"}
            for key in written
        ],
        "maxResults": PAGE_POINTS,
    }
    seen = {key: [] for key in written}
    page_sizes = []
    token = None
    for _ in range(20):
        page = sw.batch_get_asset_property_value_history(
            **request, **({"nextToken": token} if token else {}))
        assert page["errorEntries"] == [], f"page carried error entries: {page['errorEntries']!r}"
        points = 0
        for entry in page["successEntries"]:
            rows = entry["assetPropertyValueHistory"]
            points += len(rows)
            seen[entry["entryId"]].extend(
                (r["timestamp"]["timeInSeconds"], r["value"]["doubleValue"]) for r in rows)
        page_sizes.append(points)
        token = page.get("nextToken")
        if not token:
            break
    else:
        raise AssertionError(f"nextToken still present after 20 pages; page sizes {page_sizes!r}")

    assert max(page_sizes) <= PAGE_POINTS, (
        f"a page held more than maxResults={PAGE_POINTS} points: page sizes {page_sizes!r}")
    total = sum(len(p) for p in written.values())
    assert len(page_sizes) >= -(-total // PAGE_POINTS), (
        f"{total} points at {PAGE_POINTS} per page arrived in only {len(page_sizes)} page(s)")
    for key, points in written.items():
        assert seen[key] == points, (
            f"entry {key!r} paged to {seen[key]!r}; stored ascending it is {points!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
