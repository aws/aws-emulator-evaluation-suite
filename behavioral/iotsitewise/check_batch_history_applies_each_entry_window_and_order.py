"""batch-history-applies-each-entry-window-and-order."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-history-applies-each-entry-window-and-order"
GROUP = "history"
SERVICES = ["iotsitewise"]

_READINGS = (10.0, 20.0, 30.0, 40.0)
_STEP_S = 60
_MODEL_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _checked_id(minted: str, origin: str) -> str:
    """Hand back an id AWS minted once it fits the API model's ID pattern (a lowercase uuid)."""
    assert isinstance(minted, str) and _MODEL_ID.fullmatch(minted), (
        f"{origin} minted {minted!r}, which is not a lowercase 36-character uuid"
    )
    return minted


def _gone_on(undo, *codes: str):
    """Cleanup that runs ``undo`` and treats only ``codes`` as already deleted."""

    def runner() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return runner


def _await_state(read, want: str, what: str, budget_s: float = 240.0) -> None:
    """Poll ``read()`` for a status state until it is ``want``; FAILED or timeout raises."""
    deadline = time.monotonic() + budget_s
    state = None
    while time.monotonic() < deadline:
        state = read()
        if state == want:
            return
        if state == "FAILED":
            raise AssertionError(f"{what} reached FAILED while waiting for {want}")
        time.sleep(2)
    raise AssertionError(f"{what} stayed {state!r}, never {want!r}, within {budget_s}s")


def _drop_asset(sw, asset_id: str) -> None:
    """Delete the asset and wait until it reads not-found, so its model can then go."""
    try:
        sw.delete_asset(assetId=asset_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        try:
            sw.describe_asset(assetId=asset_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("asset still readable 180s after its delete")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Each entry of one history batch keeps its own window and ordering; a window excludes a
    reading exactly at its startDate and includes one exactly at its endDate.

    Reference: https://docs.aws.amazon.com/iot-sitewise/latest/APIReference/API_BatchGetAssetPropertyValueHistoryEntry.html
    """
    sw = ctx.client("iotsitewise")
    model_id = _checked_id(sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-bhw-model-"),
        assetModelProperties=[
            {"name": "level", "dataType": "DOUBLE", "unit": "cm", "type": {"measurement": {}}}
        ],
        tags={"sim2real": CHECK},
    )["assetModelId"], "CreateAssetModel")
    ctx.on_cleanup(_gone_on(lambda m=model_id: sw.delete_asset_model(assetModelId=m),
                            "ResourceNotFoundException"))
    _await_state(lambda: sw.describe_asset_model(assetModelId=model_id)
                 ["assetModelStatus"]["state"], "ACTIVE", "asset model")
    asset_id = _checked_id(
        sw.create_asset(assetName=ctx.unique_name("sim2real-bhw-asset-"),
                        assetModelId=model_id, tags={"sim2real": CHECK})["assetId"],
        "CreateAsset",
    )
    ctx.on_cleanup(lambda a=asset_id: _drop_asset(sw, a))
    _await_state(lambda: sw.describe_asset(assetId=asset_id)["assetStatus"]["state"],
                 "ACTIVE", "asset")
    prop_id = _checked_id(sw.describe_asset(assetId=asset_id)["assetProperties"][0]["id"],
                          "DescribeAsset assetProperties[0]")

    base = int(time.time()) - 1200
    stamps = [base + _STEP_S * i for i in range(len(_READINGS))]
    put = sw.batch_put_asset_property_value(entries=[{
        "entryId": "seed", "assetId": asset_id, "propertyId": prop_id,
        "propertyValues": [
            {"value": {"doubleValue": v}, "timestamp": {"timeInSeconds": t}, "quality": "GOOD"}
            for v, t in zip(_READINGS, stamps)
        ],
    }])
    assert put["errorEntries"] == [], f"the write was refused: {put['errorEntries']!r}"

    target = {"assetId": asset_id, "propertyId": prop_id}
    entries = [
        # Starts exactly on reading 0 and ends exactly on reading 1, oldest first.
        {"entryId": "early", **target, "startDate": stamps[0], "endDate": stamps[1],
         "timeOrdering": "ASCENDING"},
        # Starts exactly on reading 1 and ends exactly on reading 3, newest first.
        {"entryId": "late", **target, "startDate": stamps[1], "endDate": stamps[3],
         "timeOrdering": "DESCENDING"},
        {"entryId": "all", **target, "startDate": stamps[0] - 60, "endDate": stamps[3] + 60,
         "timeOrdering": "ASCENDING"},
    ]
    deadline = time.monotonic() + 120
    while True:
        got = sw.batch_get_asset_property_value_history(entries=entries)
        rows = {e["entryId"]: [(p["timestamp"]["timeInSeconds"], p["value"]["doubleValue"])
                               for p in e["assetPropertyValueHistory"]]
                for e in got["successEntries"]}
        if len(rows.get("all", [])) == len(_READINGS):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the full-window entry never returned all readings: {got!r}")
        time.sleep(2)

    assert got["errorEntries"] == [], f"error entries: {got['errorEntries']!r}"
    pairs = list(zip(stamps, _READINGS))
    assert rows["all"] == pairs, f"'all' returned {rows['all']!r}, expected {pairs!r}"
    assert rows["early"] == pairs[1:2], (
        f"'early' returned {rows['early']!r}, expected {pairs[1:2]!r}"
    )
    assert rows["late"] == pairs[2:][::-1], (
        f"'late' returned {rows['late']!r}, expected {pairs[2:][::-1]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
