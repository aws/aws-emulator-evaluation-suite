"""get-interpolated-asset-property-values-rejects-an-unsupported-interpolation-type."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-interpolated-asset-property-values-rejects-an-unsupported-interpolation-type"
GROUP = "data-plane"
SERVICES = ["iotsitewise"]

_GONE = "ResourceNotFoundException"
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _shaped(value, what):
    """``value`` when it is a lowercase UUID, the shape AWS gives every SiteWise id."""
    assert isinstance(value, str) and _UUID.fullmatch(value), (
        f"{what} was {value!r}, not a UUID")
    return value


def _refusal(call):
    """(code, message) of the error ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"the request was accepted and answered {answer!r}")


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
        assetModelDescription="sim2real interpolation type rules",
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


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """GetInterpolatedAssetPropertyValues accepts only its two interpolation types: linear and
    last-observation-carried-forward answer differently between two readings; any other is refused.
    """
    sw = ctx.client("iotsitewise")
    asset, prop = _measured_asset(ctx, sw)
    t0 = int(time.time()) - 900
    _ingest_two(sw, asset, prop, t0, 12.0, 36.0, 180)

    def ask(kind):
        return sw.get_interpolated_asset_property_values(
            assetId=asset, propertyId=prop, startTimeInSeconds=t0, endTimeInSeconds=t0 + 180,
            quality="GOOD", intervalInSeconds=60, type=kind)

    linear = _until(lambda: _point_at(ask("LINEAR_INTERPOLATION"), t0 + 60), bool,
                    "a linear value between the two readings", 120.0)
    assert abs(linear["doubleValue"] - 20.0) < 1e-6, (
        f"a third of the way from 12.0 to 36.0 interpolated linearly to {linear!r}, expected 20.0")

    carried = _until(lambda: _point_at(ask("LOCF_INTERPOLATION"), t0 + 60), bool,
                     "a carried-forward value between the two readings", 120.0)
    assert carried == {"doubleValue": 12.0}, (
        f"carrying the last observation forward gave {carried!r}, expected the earlier 12.0")

    unsupported = "SPLINE_INTERPOLATION"
    refused = _refusal(lambda: ask(unsupported))
    assert refused == ("InvalidRequestException",
                       f"Given interpolation type {unsupported} is not supported"), (
        f"interpolation type {unsupported!r} was answered {refused!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
