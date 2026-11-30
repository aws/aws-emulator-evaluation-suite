"""batch-value-history-isolates-a-failing-entry-rejected."""
from __future__ import annotations

import time
import uuid
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'batch-value-history-isolates-a-failing-entry-rejected'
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


def _refusal(fn) -> tuple:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _readings(entry: dict) -> list:
    return [(p["timestamp"]["timeInSeconds"], p["value"]["integerValue"], p["quality"])
            for p in entry["assetPropertyValueHistory"]]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A BatchGetAssetPropertyValueHistory entry naming an unknown asset or an inverted window fails
    alone in errorEntries while its sibling still returns history; a reused entry id refuses the call.
    """
    sw = ctx.client("iotsitewise")
    model = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-bvhr-model-"),
        assetModelProperties=[{"name": "Flow", "dataType": "INTEGER",
                               "type": {"measurement": {}}}],
        tags={"sim2real": CHECK},
    )
    model_id = model["assetModelId"]
    ctx.on_cleanup(lambda mid=model_id: _gone_or_raise(
        lambda: sw.delete_asset_model(assetModelId=mid), "ResourceNotFoundException"))
    described = _await_state(lambda: sw.describe_asset_model(assetModelId=model_id),
                             "assetModelStatus")
    prop_id = described["assetModelProperties"][0]["id"]

    asset = sw.create_asset(assetName=ctx.unique_name("sim2real-bvhr-asset-"),
                            assetModelId=model_id, tags={"sim2real": CHECK})
    asset_id = asset["assetId"]
    ctx.on_cleanup(lambda aid=asset_id: _drop_asset(sw, aid))
    _await_state(lambda: sw.describe_asset(assetId=asset_id), "assetStatus")

    base = int(time.time()) - 300
    stored = [(base + 30 * i, 7 * (i + 1), "GOOD") for i in range(3)]
    put = sw.batch_put_asset_property_value(entries=[{
        "entryId": "flow-readings",
        "assetId": asset_id,
        "propertyId": prop_id,
        "propertyValues": [{"value": {"integerValue": v}, "timestamp": {"timeInSeconds": t},
                            "quality": q} for t, v, q in stored],
    }])
    assert put["errorEntries"] == [], f"ingest refused values: {put['errorEntries']!r}"

    def when(seconds: int) -> datetime:
        return datetime.fromtimestamp(seconds, tz=timezone.utc)

    good = {"entryId": "known", "assetId": asset_id, "propertyId": prop_id,
            "startDate": when(base - 30), "endDate": when(base + 120),
            "timeOrdering": "ASCENDING"}
    unknown_asset = str(uuid.uuid4())
    request = [
        good,
        {"entryId": "unknown-asset", "assetId": unknown_asset, "propertyId": prop_id,
         "startDate": when(base - 30), "endDate": when(base + 120)},
        {"entryId": "inverted-window", "assetId": asset_id, "propertyId": prop_id,
         "startDate": when(base + 120), "endDate": when(base - 30)},
    ]
    deadline = time.monotonic() + 120
    while True:
        out = sw.batch_get_asset_property_value_history(entries=request)
        got = {e["entryId"]: e for e in out["successEntries"]}
        if len(got.get("known", {}).get("assetPropertyValueHistory", [])) == len(stored):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the known entry never returned all stored readings: {out!r}")
        time.sleep(2)
    assert out["skippedEntries"] == [], f"entries were skipped: {out['skippedEntries']!r}"
    assert sorted(got) == ["known"], f"success entry ids were {sorted(got)!r}, expected only 'known'"
    history = _readings(got["known"])
    assert history == stored, f"the sibling entry's history {history!r} != stored {stored!r}"
    failed = {e["entryId"]: (e["errorCode"], e["errorMessage"]) for e in out["errorEntries"]}
    assert failed == {
        "unknown-asset": ("ResourceNotFoundException",
                          f"Property not found (Property Id = {prop_id}, Asset Id = {unknown_asset})"),
        "inverted-window": ("InvalidRequestException", "[Start date must be before end date.]"),
    }, f"error entries were {failed!r}"

    # The same entry with its window put right is served.
    fixed = dict(request[2], startDate=when(base - 30), endDate=when(base + 120))
    again = sw.batch_get_asset_property_value_history(entries=[fixed])
    assert again["errorEntries"] == [], f"the repaired window still failed: {again['errorEntries']!r}"
    repaired = _readings(again["successEntries"][0])
    assert repaired == stored, f"the repaired window returned {repaired!r}, expected {stored!r}"

    twin = dict(good)
    assert _refusal(lambda: sw.batch_get_asset_property_value_history(entries=[good, twin])) == (
        "InvalidRequestException", "Entry Id is not unique")
    twin["entryId"] = "known-again"
    paired = sw.batch_get_asset_property_value_history(entries=[good, twin])
    ids = sorted(e["entryId"] for e in paired["successEntries"])
    assert ids == ["known", "known-again"], f"distinct entry ids were served as {ids!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
