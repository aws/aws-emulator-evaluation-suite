"""interpolated-values-page-ascending-over-fresh-readings."""
from __future__ import annotations

import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "interpolated-values-page-ascending-over-fresh-readings"
GROUP = "pagination"
SERVICES = ["iotsitewise"]

STEP_S = 60       # spacing of the written readings
INTERVAL_S = 30   # spacing of the interpolated values
SLOPE = 0.5       # value units per second along the written ramp
PAGE_SIZE = 3


def _ignore_missing(undo):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return run_undo


def _wait_active(read, what: str) -> None:
    deadline = time.monotonic() + 180.0
    while True:
        status = read()
        if status["state"] == "ACTIVE":
            return
        if status["state"] == "FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"{what} stopped short of ACTIVE: {status!r}")
        time.sleep(2)


def _drop_asset(sw, asset_id: str) -> None:
    sw.delete_asset(assetId=asset_id)
    deadline = time.monotonic() + 40.0
    while True:
        try:
            sw.describe_asset(assetId=asset_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("asset outlived DeleteAsset by 40 s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Paging GetInterpolatedAssetPropertyValues over readings just written returns each interval's
    linear value once, in ascending time, from the start time through the end time.
    """
    sw = ctx.client("iotsitewise")
    model_id = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-interp-model-"),
        assetModelProperties=[
            {"name": "TankLevel", "dataType": "DOUBLE", "type": {"measurement": {}}}
        ],
        tags={"sim2real": CHECK},
    )["assetModelId"]
    ctx.on_cleanup(_ignore_missing(lambda: sw.delete_asset_model(assetModelId=model_id)))
    _wait_active(lambda: sw.describe_asset_model(assetModelId=model_id)["assetModelStatus"],
                 "asset model")
    prop_id = sw.describe_asset_model(assetModelId=model_id)["assetModelProperties"][0]["id"]

    asset_id = sw.create_asset(assetName=ctx.unique_name("sim2real-interp-asset-"),
                               assetModelId=model_id, tags={"sim2real": CHECK})["assetId"]
    ctx.on_cleanup(_ignore_missing(lambda: _drop_asset(sw, asset_id)))
    _wait_active(lambda: sw.describe_asset(assetId=asset_id)["assetStatus"], "asset")

    # A ramp of four readings on whole minutes, ending two minutes in the past.
    t0 = (int(time.time()) // 60) * 60 - 300
    points = [t0 + STEP_S * i for i in range(4)]
    put = sw.batch_put_asset_property_value(entries=[{
        "entryId": "ramp",
        "assetId": asset_id,
        "propertyId": prop_id,
        "propertyValues": [
            {"value": {"doubleValue": SLOPE * (t - t0)},
             "timestamp": {"timeInSeconds": t, "offsetInNanos": 0}, "quality": "GOOD"}
            for t in points
        ],
    }])
    assert put["errorEntries"] == [], f"ingest refused the ramp: {put['errorEntries']!r}"

    end = points[-1]
    expected_times = list(range(t0, end + 1, INTERVAL_S))
    expected = [(t, SLOPE * (t - t0)) for t in expected_times]

    # The readings become queryable after ingest: poll the raw history until all four are back.
    deadline = time.monotonic() + 120.0
    while True:
        raw = sw.get_asset_property_value_history(
            assetId=asset_id, propertyId=prop_id,
            startDate=datetime.fromtimestamp(t0 - 1, tz=timezone.utc),
            endDate=datetime.fromtimestamp(end + 1, tz=timezone.utc), maxResults=20,
        )["assetPropertyValueHistory"]
        if len(raw) == len(points):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"history held {len(raw)} of {len(points)} readings after 120 s")
        time.sleep(2)

    pages = []
    token = None
    while True:
        kwargs = {"nextToken": token} if token else {}
        page = sw.get_interpolated_asset_property_values(
            assetId=asset_id, propertyId=prop_id,
            startTimeInSeconds=t0, endTimeInSeconds=end,
            quality="GOOD", intervalInSeconds=INTERVAL_S, type="LINEAR_INTERPOLATION",
            maxResults=PAGE_SIZE, **kwargs,
        )
        pages.append(page["interpolatedAssetPropertyValues"])
        token = page.get("nextToken")
        if not token:
            break
        assert len(pages) <= len(expected_times), f"still paging after {len(pages)} pages"

    sizes = [len(p) for p in pages]
    assert all(s <= PAGE_SIZE for s in sizes), f"a page exceeded maxResults {PAGE_SIZE}: {sizes!r}"
    assert len(pages) >= 2, f"{len(expected_times)} values at maxResults {PAGE_SIZE}: pages {sizes!r}"
    got = [(v["timestamp"]["timeInSeconds"], v["value"]["doubleValue"]) for p in pages for v in p]
    assert [t for t, _ in got] == expected_times, (
        f"interpolated timestamps {[t for t, _ in got]!r}, expected {expected_times!r}"
    )
    off = [(t, v, e) for (t, v), (_, e) in zip(got, expected) if abs(v - e) > 1e-6]
    assert not off, f"interpolated values off the ramp (time, got, expected): {off!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
