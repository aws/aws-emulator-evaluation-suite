"""batch-get-latest-value-follows-newest-timestamp-not-last-write."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-latest-value-follows-newest-timestamp-not-last-write"
GROUP = "data-plane"
SERVICES = ["iotsitewise"]


_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _uuid(value: str, label: str) -> str:
    """Return ``value`` once it has the lowercase UUID shape IoT SiteWise issues for ids."""
    assert isinstance(value, str) and _UUID.fullmatch(value), f"{label} id was not a UUID: {value!r}"
    return value


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _settle(read, field: str, label: str, budget_s: float = 240.0):
    """Poll ``read()`` until ``[field]['state']`` is ACTIVE; FAILED or the budget raises."""
    deadline = time.monotonic() + budget_s
    while True:
        body = read()
        state = body[field]["state"]
        if state == "ACTIVE":
            return body
        if state == "FAILED":
            raise AssertionError(f"{label} settled FAILED: {body[field].get('error')!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"{label} still {state!r} after {budget_s}s")
        time.sleep(2)


def _gone(read, label: str, budget_s: float = 180.0) -> None:
    """Poll ``read()`` until it raises ResourceNotFoundException."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"{label} still readable {budget_s}s after its delete")
        time.sleep(2)


def _latest(sw, asset_id: str, prop_ids: dict) -> dict:
    """One BatchGetAssetPropertyValue over every entry, keyed by entryId."""
    entries = [
        {"entryId": entry_id, "assetId": asset_id, "propertyId": pid}
        for entry_id, pid in prop_ids.items()
    ]
    got = sw.batch_get_asset_property_value(entries=entries)
    assert got["errorEntries"] == [], f"latest-value read refused entries: {got['errorEntries']!r}"
    return {e["entryId"]: e.get("assetPropertyValue") for e in got["successEntries"]}


def _put(sw, asset_id: str, pid: str, entry_id: str, value: float, seconds: int) -> None:
    resp = sw.batch_put_asset_property_value(
        entries=[{
            "entryId": entry_id,
            "assetId": asset_id,
            "propertyId": pid,
            "propertyValues": [{
                "value": {"doubleValue": value},
                "timestamp": {"timeInSeconds": seconds, "offsetInNanos": 0},
                "quality": "GOOD",
            }],
        }]
    )
    assert resp["errorEntries"] == [], f"write of {value!r} at {seconds} refused: {resp['errorEntries']!r}"


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """The latest value BatchGetAssetPropertyValue returns is the one with the newest timestamp:
    a later write of an older reading does not displace it, and a newer one does, per entry.
    """
    sw = ctx.client("iotsitewise")
    model_name = ctx.unique_name("sim2real-latest-model-")
    model = sw.create_asset_model(
        assetModelName=model_name,
        assetModelDescription="sim2real latest value ordering",
        assetModelProperties=[
            {"name": "Pressure", "dataType": "DOUBLE", "unit": "kPa", "type": {"measurement": {}}},
            {"name": "Torque", "dataType": "DOUBLE", "unit": "Nm", "type": {"measurement": {}}},
        ],
        tags={"sim2real": CHECK},
    )
    model_id = _uuid(model["assetModelId"], "asset model")
    ctx.on_cleanup(_teardown(
        lambda mid=model_id: (
            sw.delete_asset_model(assetModelId=mid),
            _gone(lambda: sw.describe_asset_model(assetModelId=mid), "asset model"),
        ),
        "ResourceNotFoundException",
    ))
    described = _settle(
        lambda: sw.describe_asset_model(assetModelId=model_id), "assetModelStatus", "asset model"
    )
    prop_ids = {p["name"]: _uuid(p["id"], "property") for p in described["assetModelProperties"]}
    assert set(prop_ids) == {"Pressure", "Torque"}, f"model properties were {sorted(prop_ids)!r}"

    asset = sw.create_asset(
        assetName=ctx.unique_name("sim2real-latest-asset-"),
        assetModelId=model_id,
        tags={"sim2real": CHECK},
    )
    asset_id = _uuid(asset["assetId"], "asset")
    ctx.on_cleanup(_teardown(
        lambda aid=asset_id: (
            sw.delete_asset(assetId=aid),
            _gone(lambda: sw.describe_asset(assetId=aid), "asset"),
        ),
        "ResourceNotFoundException",
    ))
    _settle(lambda: sw.describe_asset(assetId=asset_id), "assetStatus", "asset")

    entry_ids = {"pressure": prop_ids["Pressure"], "torque": prop_ids["Torque"]}
    before = _latest(sw, asset_id, entry_ids)
    assert set(before) == {"pressure", "torque"}, f"success entries were {sorted(before)!r}"
    assert before["pressure"] is None and before["torque"] is None, (
        f"properties with no data already carried a latest value: {before!r}"
    )

    now = int(time.time())
    newest, older = now - 60, now - 600
    _put(sw, asset_id, prop_ids["Pressure"], "p-newest", 101.5, newest)
    _put(sw, asset_id, prop_ids["Pressure"], "p-older", 77.25, older)
    _put(sw, asset_id, prop_ids["Torque"], "t-only", 12.0, older)

    deadline = time.monotonic() + 120
    while True:
        seen = _latest(sw, asset_id, entry_ids)
        if seen["pressure"] is not None and seen["torque"] is not None:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"written values never became the latest value: {seen!r}")
        time.sleep(2)

    p, t = seen["pressure"], seen["torque"]
    assert (p["value"].get("doubleValue"), p["timestamp"]["timeInSeconds"]) == (101.5, newest), (
        f"pressure latest was {p!r}; expected 101.5 at the newest timestamp, not the later-written 77.25"
    )
    assert (t["value"].get("doubleValue"), t["timestamp"]["timeInSeconds"]) == (12.0, older), (
        f"torque latest was {t!r}; expected its only reading 12.0"
    )

    _put(sw, asset_id, prop_ids["Pressure"], "p-newer-still", 140.0, now - 5)
    deadline = time.monotonic() + 120
    while True:
        after = _latest(sw, asset_id, entry_ids)
        if (after["pressure"] or {}).get("value", {}).get("doubleValue") == 140.0:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"a newer reading never displaced the latest value: {after!r}")
        time.sleep(2)
    assert after["pressure"]["timestamp"]["timeInSeconds"] == now - 5, (
        f"pressure latest timestamp {after['pressure']['timestamp']!r}, expected {now - 5}"
    )
    assert (after["torque"] or {}).get("value", {}).get("doubleValue") == 12.0, (
        f"a write to pressure changed torque's latest value: {after['torque']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
