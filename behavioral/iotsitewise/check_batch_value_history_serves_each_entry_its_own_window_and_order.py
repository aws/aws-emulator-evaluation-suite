"""batch-value-history-serves-each-entry-its-own-window-and-order."""
from __future__ import annotations

import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'batch-value-history-serves-each-entry-its-own-window-and-order'
GROUP = 'data-plane'
SERVICES = ['iotsitewise']


def _gone_or_raise(fn, *missing: str) -> None:
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in missing:
            raise


def _await_state(read, key: str, budget_s: float = 240.0) -> dict:
    """Poll ``read()`` until its ``key`` status is ACTIVE; FAILED or the budget ends it."""
    deadline = time.monotonic() + budget_s
    while True:
        out = read()
        state = out[key]["state"]
        if state == "ACTIVE":
            return out
        if state == "FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"{key} ended at {state!r}: {out[key].get('error')!r}")
        time.sleep(2)


def _await_asset_gone(sw, asset_id: str, budget_s: float = 240.0) -> None:
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        try:
            sw.describe_asset(assetId=asset_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"asset still described after {budget_s}s of deletion")


def _drop_asset(sw, asset_id: str) -> None:
    _gone_or_raise(lambda: sw.delete_asset(assetId=asset_id), "ResourceNotFoundException")
    _await_asset_gone(sw, asset_id)


def _readings(entry: dict) -> list:
    return [(p["timestamp"]["timeInSeconds"], p["value"]["integerValue"], p["quality"])
            for p in entry["assetPropertyValueHistory"]]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """One BatchGetAssetPropertyValueHistory call answers every entry with its own time window,
    quality filter and ordering over the same stored property, keyed by the caller's entry ids.
    """
    sw = ctx.client("iotsitewise")
    model = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-bvh-model-"),
        assetModelProperties=[{"name": "Pressure", "dataType": "INTEGER",
                               "type": {"measurement": {}}}],
        tags={"sim2real": CHECK},
    )
    model_id = model["assetModelId"]
    ctx.on_cleanup(lambda mid=model_id: _gone_or_raise(
        lambda: sw.delete_asset_model(assetModelId=mid), "ResourceNotFoundException"))
    described = _await_state(lambda: sw.describe_asset_model(assetModelId=model_id),
                             "assetModelStatus")
    prop_id = described["assetModelProperties"][0]["id"]

    asset = sw.create_asset(assetName=ctx.unique_name("sim2real-bvh-asset-"),
                            assetModelId=model_id, tags={"sim2real": CHECK})
    asset_id = asset["assetId"]
    ctx.on_cleanup(lambda aid=asset_id: _drop_asset(sw, aid))
    _await_state(lambda: sw.describe_asset(assetId=asset_id), "assetStatus")

    base = int(time.time()) - 600
    stored = [(base + 60 * i, 10 * (i + 1), q)
              for i, q in enumerate(["GOOD", "BAD", "GOOD", "UNCERTAIN", "GOOD"])]
    put = sw.batch_put_asset_property_value(entries=[{
        "entryId": "pressure-readings",
        "assetId": asset_id,
        "propertyId": prop_id,
        "propertyValues": [{"value": {"integerValue": v}, "timestamp": {"timeInSeconds": t},
                            "quality": q} for t, v, q in stored],
    }])
    assert put["errorEntries"] == [], f"ingest refused values: {put['errorEntries']!r}"

    def when(seconds: int) -> datetime:
        return datetime.fromtimestamp(seconds, tz=timezone.utc)

    whole = {"assetId": asset_id, "propertyId": prop_id,
             "startDate": when(base - 30), "endDate": when(base + 300)}
    request = [
        dict(whole, entryId="all-ascending", timeOrdering="ASCENDING"),
        dict(whole, entryId="all-descending", timeOrdering="DESCENDING"),
        dict(whole, entryId="good-only", qualities=["GOOD"], timeOrdering="ASCENDING"),
        dict(whole, entryId="middle-window", startDate=when(base + 30),
             endDate=when(base + 210), timeOrdering="ASCENDING"),
    ]
    deadline = time.monotonic() + 120
    while True:
        out = sw.batch_get_asset_property_value_history(entries=request)
        got = {e["entryId"]: e for e in out["successEntries"]}
        if len(got.get("all-ascending", {}).get("assetPropertyValueHistory", [])) == len(stored):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"stored readings never all became readable: {out!r}")
        time.sleep(2)

    assert out["errorEntries"] == [], f"entries failed: {out['errorEntries']!r}"
    assert out["skippedEntries"] == [], f"entries were skipped: {out['skippedEntries']!r}"
    assert sorted(got) == sorted(e["entryId"] for e in request), (
        f"success entry ids {sorted(got)!r} differ from the requested ids")
    assert _readings(got["all-ascending"]) == stored, (
        f"ascending history {_readings(got['all-ascending'])!r} != stored {stored!r}")
    assert _readings(got["all-descending"]) == stored[::-1], (
        f"descending history {_readings(got['all-descending'])!r} != reversed {stored[::-1]!r}")
    good = [r for r in stored if r[2] == "GOOD"]
    assert _readings(got["good-only"]) == good, (
        f"GOOD-only history {_readings(got['good-only'])!r} != {good!r}")
    middle = [r for r in stored if base + 30 <= r[0] <= base + 210]
    assert _readings(got["middle-window"]) == middle, (
        f"windowed history {_readings(got['middle-window'])!r} != {middle!r}")

    single = sw.get_asset_property_value_history(
        assetId=asset_id, propertyId=prop_id, startDate=when(base - 30),
        endDate=when(base + 300), qualities=["BAD"], timeOrdering="ASCENDING")
    bad = _readings(single)
    assert bad == [r for r in stored if r[2] == "BAD"], (
        f"the single-property read of BAD readings gave {bad!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
