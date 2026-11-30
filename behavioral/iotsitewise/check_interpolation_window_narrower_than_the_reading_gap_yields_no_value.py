"""interpolation-window-narrower-than-the-reading-gap-yields-no-value."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "interpolation-window-narrower-than-the-reading-gap-yields-no-value"
GROUP = "data-plane"
SERVICES = ["iotsitewise"]

_GONE = "ResourceNotFoundException"
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _shaped(value, what):
    """``value`` when it is a lowercase UUID, the shape AWS gives every SiteWise id."""
    assert isinstance(value, str) and _UUID.fullmatch(value), (
        f"{what} was {value!r}, not a UUID")
    return value


def _until(read, done, what, budget_s=180.0):
    """Re-read until ``done(value)`` holds; raises naming ``what`` once the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _is_gone(read):
    try:
        read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == _GONE:
            return True
        raise
    return False


def _remove(delete, read, what):
    """Delete, then wait until the describe answers not-found, so dependants delete after it."""
    def go():
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != _GONE:
                raise
        _until(lambda: _is_gone(read), bool, f"{what} deletion", budget_s=150.0)
    return go


def _measured_asset(ctx, sw):
    """An ACTIVE asset of a model with one DOUBLE measurement: (asset id, property id)."""
    model = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-interp-model-"),
        assetModelDescription="sim2real interpolation window",
        assetModelProperties=[{"name": "FlowRate", "dataType": "DOUBLE", "unit": "L/min",
                               "type": {"measurement": {}}}],
        tags={"sim2real": CHECK},
    )["assetModelId"]
    ctx.on_cleanup(_remove(lambda: sw.delete_asset_model(assetModelId=model),
                           lambda: sw.describe_asset_model(assetModelId=model), "asset model"))
    _shaped(model, "the created asset model id")
    described = _until(lambda: sw.describe_asset_model(assetModelId=model),
                       lambda d: d["assetModelStatus"]["state"] in ("ACTIVE", "FAILED"),
                       "asset model activation")
    assert described["assetModelStatus"]["state"] == "ACTIVE", (
        f"asset model settled {described['assetModelStatus']!r}, expected ACTIVE")
    prop = _shaped(described["assetModelProperties"][0]["id"], "the measurement property id")

    asset = sw.create_asset(assetName=ctx.unique_name("sim2real-interp-asset-"),
                            assetModelId=model, tags={"sim2real": CHECK})["assetId"]
    ctx.on_cleanup(_remove(lambda: sw.delete_asset(assetId=asset),
                           lambda: sw.describe_asset(assetId=asset), "asset"))
    _shaped(asset, "the created asset id")
    state = _until(lambda: sw.describe_asset(assetId=asset)["assetStatus"],
                   lambda s: s["state"] in ("ACTIVE", "FAILED"), "asset activation")
    assert state["state"] == "ACTIVE", f"asset settled {state!r}, expected ACTIVE"
    return asset, prop


def _ingest_two(sw, asset, prop, t0, first, second, gap_s):
    """Store ``first`` at ``t0`` and ``second`` at ``t0 + gap_s``, both GOOD."""
    put = sw.batch_put_asset_property_value(entries=[{
        "entryId": "pair", "assetId": asset, "propertyId": prop,
        "propertyValues": [
            {"value": {"doubleValue": first}, "quality": "GOOD",
             "timestamp": {"timeInSeconds": t0, "offsetInNanos": 0}},
            {"value": {"doubleValue": second}, "quality": "GOOD",
             "timestamp": {"timeInSeconds": t0 + gap_s, "offsetInNanos": 0}},
        ],
    }])
    assert put["errorEntries"] == [], f"the readings were refused: {put['errorEntries']!r}"


def _point_at(answer, second):
    """The interpolated value stamped at ``second``, or None when the answer has none."""
    for point in answer["interpolatedAssetPropertyValues"]:
        if point["timestamp"]["timeInSeconds"] == second and point.get("value"):
            return point["value"]
    return None


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A linear interpolation window reaching both readings yields the interpolated value; one
    narrower than the distance to them yields that timestamp with no value, marking the data gap.
    """
    sw = ctx.client("iotsitewise")
    asset, prop = _measured_asset(ctx, sw)
    t0 = int(time.time()) - 1200
    _ingest_two(sw, asset, prop, t0, 5.0, 65.0, 240)

    def ask(window_s):
        return sw.get_interpolated_asset_property_values(
            assetId=asset, propertyId=prop, startTimeInSeconds=t0 + 60, endTimeInSeconds=t0 + 120,
            quality="GOOD", intervalInSeconds=60, type="LINEAR_INTERPOLATION",
            intervalWindowInSeconds=window_s)

    wide = _until(lambda: _point_at(ask(240), t0 + 120), bool,
                  "an interpolated value inside a window reaching both readings", 120.0)
    assert abs(wide["doubleValue"] - 35.0) < 1e-6, (
        f"halfway between 5.0 and 65.0 interpolated to {wide!r}, expected 35.0")

    narrow = ask(30)["interpolatedAssetPropertyValues"]
    stamped = {p["timestamp"]["timeInSeconds"]: p.get("value") for p in narrow}
    assert t0 + 120 in stamped, (
        f"a 30 s window omitted the interval at offset 120 s: {sorted(stamped)!r}")
    assert not stamped[t0 + 120], (
        f"a 30 s window around offset 120 s reaches no reading yet produced {stamped[t0 + 120]!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
