"""sitewise-asset-property-value-round-trips-through-the-data-plane."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sitewise-asset-property-value-round-trips-through-the-data-plane"
#: Every asset model and asset this check creates carries this tag.
_TAGS = {"sim2real": CHECK}
GROUP = "asset-property-data-plane"
SERVICES = ["iotsitewise"]

#: Every asset-model transition measured in this account settled in 6.2 s. 180 s is the tail
#: allowance, and it is deliberately BELOW 300 so this suite does not lift its own wrapper to 1800 s.
_SETTLE_DEADLINE_S = 180.0

_MEASUREMENT = {"name": "ActivePower", "dataType": "DOUBLE", "type": {"measurement": {}}}


def _reaper(sw, ids: list[str]):
    """A single net over every model this check creates: issue every delete, THEN wait once.

    Asset-model deletion is asynchronous AND reverse-dependency ordered, so a per-create net would
    serialise a delete-and-wait per model and make teardown's clock the sum. This issues all the
    deletes newest-first and waits once.
    """

    def _reap() -> None:
        live: list[str] = []
        for _ in range(12):
            live = []
            for model_id in reversed(ids):
                try:
                    sw.describe_asset_model(assetModelId=model_id)
                except ClientError as exc:
                    if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                        continue
                    raise
                live.append(model_id)
                try:
                    sw.delete_asset_model(assetModelId=model_id)
                except ClientError as exc:
                    if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                        raise
            if not live:
                return
            time.sleep(5.0)
        raise AssertionError(f"iotsitewise asset models survived teardown: {live!r}")

    return _reap


def _settle(sw, model_id: str) -> dict:
    """Poll one asset model to a TERMINAL state and return its status."""
    deadline = time.monotonic() + _SETTLE_DEADLINE_S
    last = None
    while time.monotonic() < deadline:
        last = sw.describe_asset_model(assetModelId=model_id)["assetModelStatus"]
        if last["state"] in ("ACTIVE", "FAILED"):
            return last
        time.sleep(3.0)
    raise AssertionError(
        f"asset model {model_id!r} never left {last!r} within {_SETTLE_DEADLINE_S}s"
    )


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A DOUBLE value written with BatchPutAssetPropertyValue, with no `quality` in the request,
    is readable through GetAssetPropertyValue with the same value and timestamp and a derived
    `quality` of GOOD — the field an emulator could default differently from real AWS."""
    sw = ctx.client("iotsitewise")
    models: list[str] = []
    assets: list[str] = []

    def _reap_assets() -> None:
        """Assets go before their model; registered second so LIFO pops it FIRST."""
        for asset_id in reversed(assets):
            try:
                sw.delete_asset(assetId=asset_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        for _ in range(12):
            live = []
            for asset_id in assets:
                try:
                    sw.describe_asset(assetId=asset_id)
                    live.append(asset_id)
                except ClientError as exc:
                    if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                        raise
            if not live:
                return
            time.sleep(5.0)
        raise AssertionError(f"iotsitewise assets survived teardown: {assets!r}")

    ctx.on_cleanup(_reaper(sw, models))  # pops LAST
    ctx.on_cleanup(_reap_assets)  # pops FIRST — reverse dependency order

    model_id = sw.create_asset_model(
        tags=_TAGS,
        assetModelName=ctx.unique_name("sim2real-scn-sw-dp-"),
        assetModelProperties=[_MEASUREMENT],
    )["assetModelId"]
    models.append(model_id)
    assert _settle(sw, model_id)["state"] == "ACTIVE", "the model did not reach ACTIVE"

    asset_id = sw.create_asset(
        tags=_TAGS,
        assetName=ctx.unique_name("sim2real-scn-sw-dpasset-"), assetModelId=model_id)["assetId"]
    assets.append(asset_id)
    deadline = time.monotonic() + _SETTLE_DEADLINE_S
    asset_state = None
    while time.monotonic() < deadline:
        asset_state = sw.describe_asset(assetId=asset_id)["assetStatus"]["state"]
        if asset_state in ("ACTIVE", "FAILED"):
            break
        time.sleep(3.0)
    assert asset_state == "ACTIVE", f"the asset settled at {asset_state!r}, expected ACTIVE"

    asset_props = sw.describe_asset(assetId=asset_id)["assetProperties"]
    assert [p["name"] for p in asset_props] == ["ActivePower"], (
        f"the asset reports properties {[p['name'] for p in asset_props]!r}"
    )
    property_id = asset_props[0]["id"]

    seconds = int(time.time())
    written = sw.batch_put_asset_property_value(entries=[{
        "entryId": "sim2real-entry-1",
        "assetId": asset_id,
        "propertyId": property_id,
        "propertyValues": [{
            "value": {"doubleValue": 42.5},
            "timestamp": {"timeInSeconds": seconds, "offsetInNanos": 0},
        }],
    }])
    assert written["errorEntries"] == [], (
        f"BatchPutAssetPropertyValue reported {written['errorEntries']!r}; a legal write reports an "
        f"empty errorEntries list rather than raising"
    )

    deadline = time.monotonic() + 120.0
    latest = None
    while time.monotonic() < deadline:
        latest = sw.get_asset_property_value(assetId=asset_id, propertyId=property_id).get(
            "propertyValue")
        if latest is not None:
            break
        time.sleep(2.0)
    assert latest is not None, "the written value never became readable within 120s"
    assert latest["value"] == {"doubleValue": 42.5}, (
        f"the value read back as {latest['value']!r}, written as {{'doubleValue': 42.5}}"
    )
    assert latest["timestamp"]["timeInSeconds"] == seconds, (
        f"the timestamp read back as {latest['timestamp']!r}, written at {seconds}"
    )
    assert latest["quality"] == "GOOD", (
        f"the value read back with quality {latest.get('quality')!r}; real AWS derives GOOD for a "
        f"write that supplied no quality at all"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
