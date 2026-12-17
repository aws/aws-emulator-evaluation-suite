"""transform-property-maps-each-celsius-reading-to-fahrenheit."""
from __future__ import annotations

import math
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transform-property-maps-each-celsius-reading-to-fahrenheit"
GROUP = "computed-properties"
SERVICES = ["iotsitewise"]


_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _uuid(value, what: str) -> str:
    """``value`` when it has the lowercase UUID form SiteWise gives its ids; otherwise a failure."""
    assert isinstance(value, str) and _UUID.fullmatch(value), (
        f"{what} does not have the UUID form: {type(value).__name__} of length "
        f"{len(value) if isinstance(value, str) else 0}"
    )
    return value

_CELSIUS = (21.5, -40.0, 100.0)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _stop_at(ctx, cap: float) -> float:
    left = ctx.time_left()
    left = 600.0 if left is None else left
    return time.monotonic() + max(5.0, min(cap, left - 30.0))


def _until_active(ctx, read, what: str) -> None:
    stop = _stop_at(ctx, 240.0)
    while True:
        state = read()["state"]
        if state == "ACTIVE":
            return
        if state == "FAILED":
            raise AssertionError(f"{what} settled FAILED")
        if time.monotonic() > stop:
            raise AssertionError(f"{what} still {state!r}, never ACTIVE")
        time.sleep(2)


def _until_gone(ctx, read, what: str) -> None:
    stop = _stop_at(ctx, 240.0)
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError(f"{what} was still readable after its delete")
        time.sleep(2)


def _history(sw, asset_id: str, prop_id: str) -> list:
    """Every stored point of one property, in the order the history pages return them."""
    points: list = []
    kwargs = {"assetId": asset_id, "propertyId": prop_id, "maxResults": 100}
    while True:
        page = sw.get_asset_property_value_history(**kwargs)
        points.extend(page["assetPropertyValueHistory"])
        token = page.get("nextToken")
        if not token:
            return points
        kwargs["nextToken"] = token


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:data-plane",
    "concern:representation",
    "plane:data",
    "dp:api",
)
def run(ctx) -> None:
    """A transform property stores one computed point per input reading, at the reading's own
    timestamp, holding the expression applied to that reading, and serves the newest as latest.

    Reference: https://docs.aws.amazon.com/iot-sitewise/latest/userguide/transforms.html
    """
    sw = ctx.client("iotsitewise")
    tag = {"sim2real": CHECK}

    model = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-behav-xform-model-"),
        assetModelProperties=[
            {"name": "Celsius", "dataType": "DOUBLE", "unit": "C", "type": {"measurement": {}}},
            {
                "name": "Fahrenheit",
                "dataType": "DOUBLE",
                "unit": "F",
                "type": {
                    "transform": {
                        "expression": "9 / 5 * c + 32",
                        "variables": [{"name": "c", "value": {"propertyId": "Celsius"}}],
                    }
                },
            },
        ],
        tags=tag,
    )
    model_id = _uuid(model["assetModelId"], "the asset model id")

    def drop_model() -> None:
        sw.delete_asset_model(assetModelId=model_id)
        _until_gone(ctx, lambda: sw.describe_asset_model(assetModelId=model_id), "the asset model")

    ctx.on_cleanup(_teardown(drop_model, "ResourceNotFoundException"))
    _until_active(
        ctx,
        lambda: sw.describe_asset_model(assetModelId=model_id)["assetModelStatus"],
        "the asset model",
    )

    asset_id = sw.create_asset(
        assetName=ctx.unique_name("sim2real-behav-xform-asset-"), assetModelId=model_id, tags=tag
    )["assetId"]
    _uuid(asset_id, "the asset id")

    def drop_asset() -> None:
        sw.delete_asset(assetId=asset_id)
        _until_gone(ctx, lambda: sw.describe_asset(assetId=asset_id), "the asset")

    ctx.on_cleanup(_teardown(drop_asset, "ResourceNotFoundException"))
    _until_active(ctx, lambda: sw.describe_asset(assetId=asset_id)["assetStatus"], "the asset")
    props = {
        p["name"]: _uuid(p["id"], f"the id of property {p['name']}")
        for p in sw.describe_asset(assetId=asset_id)["assetProperties"]
    }
    assert props["Celsius"] != props["Fahrenheit"], "both properties carry one id"
    assert set(props) == {"Celsius", "Fahrenheit"}, f"asset properties were {sorted(props)!r}"

    base = int(time.time()) - 120
    readings = {base + 30 * i: c for i, c in enumerate(_CELSIUS)}
    answer = sw.batch_put_asset_property_value(
        entries=[
            {
                "entryId": "celsius",
                "assetId": asset_id,
                "propertyId": props["Celsius"],
                "propertyValues": [
                    {
                        "value": {"doubleValue": c},
                        "timestamp": {"timeInSeconds": ts, "offsetInNanos": 0},
                        "quality": "GOOD",
                    }
                    for ts, c in readings.items()
                ],
            }
        ]
    )
    assert answer["errorEntries"] == [], f"the readings were refused: {answer['errorEntries']!r}"

    def stamps(points: list) -> list:
        return sorted(p["timestamp"]["timeInSeconds"] for p in points)

    stop = _stop_at(ctx, 180.0)
    points = _history(sw, asset_id, props["Fahrenheit"])
    while set(stamps(points)) != set(readings):
        if time.monotonic() > stop:
            raise AssertionError(
                f"the transform holds points at {stamps(points)!r}, expected one at each of "
                f"{sorted(readings)!r}"
            )
        time.sleep(2)
        points = _history(sw, asset_id, props["Fahrenheit"])
    assert stamps(points) == sorted(readings), (
        f"the transform stored {len(points)} points at {stamps(points)!r} for "
        f"{len(readings)} readings, expected exactly one per reading"
    )
    computed = {p["timestamp"]["timeInSeconds"]: p for p in points}

    for ts, c in readings.items():
        want = 9 / 5 * c + 32
        got = computed[ts]["value"].get("doubleValue")
        assert got is not None and math.isclose(got, want, rel_tol=1e-9, abs_tol=1e-9), (
            f"the point at reading {c!r} C holds {computed[ts]['value']!r}, expected {want!r}"
        )
        assert computed[ts]["quality"] == "GOOD", (
            f"the point computed from a GOOD reading has quality {computed[ts]['quality']!r}"
        )

    newest = max(readings)

    def latest_point():
        answer = sw.get_asset_property_value(assetId=asset_id, propertyId=props["Fahrenheit"])
        return answer.get("propertyValue")

    # The latest-value view converges after the history does; wait for the newest point.
    stop = _stop_at(ctx, 120.0)
    latest_value = latest_point()
    while latest_value is None or latest_value["timestamp"]["timeInSeconds"] != newest:
        if time.monotonic() > stop:
            break
        time.sleep(2)
        latest_value = latest_point()
    assert latest_value is not None, "the transform serves no latest value"
    assert latest_value["timestamp"]["timeInSeconds"] == newest, (
        f"the latest computed point is at {latest_value['timestamp']!r}, expected {newest}"
    )
    assert math.isclose(latest_value["value"]["doubleValue"], 9 / 5 * readings[newest] + 32), (
        f"the latest computed point holds {latest_value['value']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
