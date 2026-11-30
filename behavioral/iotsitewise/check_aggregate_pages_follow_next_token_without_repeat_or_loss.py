"""aggregate-pages-follow-next-token-without-repeat-or-loss."""
from __future__ import annotations

import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "aggregate-pages-follow-next-token-without-repeat-or-loss"
GROUP = "pagination"
SERVICES = ["iotsitewise"]

# One reading per minute bucket; each bucket's sum is its own reading.
READINGS = [3.0, 7.0, 11.0, 13.0, 17.0]
PAGE_SIZE = 2


def _gone(undo, *not_found: str):
    """A cleanup running ``undo()`` that tolerates only the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _await_state(read, label: str, budget_s: float) -> None:
    """Poll ``read()`` (returning a status dict) until ACTIVE; FAILED or the budget raises."""
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        last = read()
        if last["state"] == "ACTIVE":
            return
        if last["state"] == "FAILED":
            raise AssertionError(f"{label} settled FAILED: {last!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"{label} not ACTIVE after {budget_s:.0f}s; last status {last!r}")
        time.sleep(2)


def _await_asset_gone(sw, asset_id: str, budget_s: float = 40.0) -> None:
    sw.delete_asset(assetId=asset_id)
    deadline = time.monotonic() + budget_s
    while True:
        try:
            sw.describe_asset(assetId=asset_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"asset still describable {budget_s:.0f}s after DeleteAsset")
        time.sleep(2)


def _query(sw, asset_id, prop_id, start, end, **extra):
    return sw.get_asset_property_aggregates(
        assetId=asset_id, propertyId=prop_id, aggregateTypes=["SUM", "COUNT"],
        resolution="1m", startDate=start, endDate=end, **extra,
    )


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Following nextToken through GetAssetPropertyAggregates pages yields every minute bucket once,
    in ascending order, with no page above maxResults and no token on the last page.
    """
    sw = ctx.client("iotsitewise")

    model = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-aggpage-model-"),
        assetModelProperties=[
            {"name": "FlowRate", "dataType": "DOUBLE", "type": {"measurement": {}}}
        ],
        tags={"sim2real": CHECK},
    )
    model_id = model["assetModelId"]
    ctx.on_cleanup(_gone(lambda: sw.delete_asset_model(assetModelId=model_id),
                         "ResourceNotFoundException"))
    _await_state(lambda: sw.describe_asset_model(assetModelId=model_id)["assetModelStatus"],
                 "asset model", 180.0)
    prop_id = sw.describe_asset_model(assetModelId=model_id)["assetModelProperties"][0]["id"]

    asset = sw.create_asset(assetName=ctx.unique_name("sim2real-aggpage-asset-"),
                            assetModelId=model_id, tags={"sim2real": CHECK})
    asset_id = asset["assetId"]
    ctx.on_cleanup(_gone(lambda: _await_asset_gone(sw, asset_id), "ResourceNotFoundException"))
    _await_state(lambda: sw.describe_asset(assetId=asset_id)["assetStatus"], "asset", 180.0)

    # Whole minutes in the past, one reading 10 s into each, so every bucket is closed.
    first_minute = (int(time.time()) // 60) * 60 - 60 * (len(READINGS) + 1)
    minutes = [first_minute + 60 * i for i in range(len(READINGS))]
    put = sw.batch_put_asset_property_value(entries=[{
        "entryId": f"m{i}",
        "assetId": asset_id,
        "propertyId": prop_id,
        "propertyValues": [{
            "value": {"doubleValue": v},
            "timestamp": {"timeInSeconds": minutes[i] + 10, "offsetInNanos": 0},
            "quality": "GOOD",
        }],
    } for i, v in enumerate(READINGS)])
    assert put["errorEntries"] == [], f"ingest refused entries: {put['errorEntries']!r}"

    start = datetime.fromtimestamp(minutes[0] - 60, tz=timezone.utc)
    end = datetime.fromtimestamp(minutes[-1] + 60, tz=timezone.utc)
    # A bucket is stamped with the end of its minute.
    labels = [m + 60 for m in minutes]
    expected = dict(zip(labels, READINGS))

    # Aggregates are computed after ingest: poll one unpaged read until every bucket counts its reading.
    left = ctx.time_left()
    budget = 180.0 if left is None else max(10.0, min(180.0, left - 60.0))
    deadline = time.monotonic() + budget
    while True:
        whole = _query(sw, asset_id, prop_id, start, end, maxResults=250)
        got = {int(a["timestamp"].timestamp()): a["value"] for a in whole["aggregatedValues"]}
        if {m: got.get(m, {}).get("count") for m in labels} == {m: 1.0 for m in labels}:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"buckets never each counted one reading in {budget:.0f}s: {got!r}")
        time.sleep(2)
    assert "nextToken" not in whole, f"a 250-result read of 5 buckets carried nextToken {whole!r}"

    pages = []
    token = None
    while True:
        extra = {"maxResults": PAGE_SIZE}
        if token:
            extra["nextToken"] = token
        page = _query(sw, asset_id, prop_id, start, end, **extra)
        pages.append(page["aggregatedValues"])
        token = page.get("nextToken")
        if not token:
            break
        assert len(pages) <= len(READINGS), f"still paging after {len(pages)} pages of {PAGE_SIZE}"

    sizes = [len(p) for p in pages]
    assert all(s <= PAGE_SIZE for s in sizes), f"a page exceeded maxResults {PAGE_SIZE}: {sizes!r}"
    assert len(pages) >= 3, f"5 buckets at maxResults {PAGE_SIZE} came back in pages {sizes!r}"
    stamps = [int(a["timestamp"].timestamp()) for p in pages for a in p]
    assert stamps == labels, f"paged bucket timestamps {stamps!r}, expected {labels!r}"
    sums = {int(a["timestamp"].timestamp()): a["value"]["sum"] for p in pages for a in p}
    assert sums == expected, f"paged bucket sums {sums!r}, expected {expected!r}"
    unpaged = [int(a["timestamp"].timestamp()) for a in whole["aggregatedValues"]]
    assert stamps == unpaged, f"paged order {stamps!r} differs from the unpaged read {unpaged!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
