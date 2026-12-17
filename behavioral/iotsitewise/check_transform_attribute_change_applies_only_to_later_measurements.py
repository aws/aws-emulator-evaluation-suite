"""transform-attribute-change-applies-only-to-later-measurements."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transform-attribute-change-applies-only-to-later-measurements"
GROUP = "transforms"
SERVICES = ["iotsitewise"]

_GAIN_DEFAULT = 2.5
_GAIN_NEW = 4.0
_FIRST_READING = 4.0
_SECOND_READING = 3.0

# The form IoT SiteWise gives asset model, asset and property ids: a lowercase, non-nil UUID.
_UUID_ID = re.compile(r"(?!0{8}-0{4}-0{4}-0{4}-0{12})[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _shape_ok(value, what: str) -> str:
    assert isinstance(value, str) and _UUID_ID.fullmatch(value), f"{what} lacks the UUID form ({type(value).__name__})"
    return value


def _time_for(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 90.0))


def _await_not_found(read, label: str, budget_s: float = 180.0) -> None:
    """Poll ``read()`` until it raises ResourceNotFoundException; any other error raises."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"{label} still readable {budget_s:.0f}s after its delete")
        time.sleep(2)


def _purge_model(sw, model_id: str) -> None:
    try:
        sw.delete_asset_model(assetModelId=model_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    _await_not_found(lambda: sw.describe_asset_model(assetModelId=model_id), "asset model")


def _purge_asset(sw, asset_id: str) -> None:
    try:
        sw.delete_asset(assetId=asset_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    _await_not_found(lambda: sw.describe_asset(assetId=asset_id), "asset")


def _ready(ctx, read, key: str, label: str) -> dict:
    deadline = time.monotonic() + _time_for(ctx, 240.0)
    while True:
        got = read()
        state = got[key]["state"]
        if state == "ACTIVE":
            return got
        assert state in ("CREATING", "UPDATING", "PROPAGATING"), f"{label} settled in {got[key]!r}"
        assert time.monotonic() < deadline, f"{label} still {state!r} at its deadline"
        time.sleep(2)


def _points(sw, asset_id: str, prop_id: str, start: int, end: int) -> list:
    out, token = [], None
    while True:
        kwargs = {"assetId": asset_id, "propertyId": prop_id, "startDate": start, "endDate": end,
                  "timeOrdering": "ASCENDING"}
        if token:
            kwargs["nextToken"] = token
        page = sw.get_asset_property_value_history(**kwargs)
        out.extend((p["timestamp"]["timeInSeconds"], p["value"].get("doubleValue"))
                   for p in page["assetPropertyValueHistory"])
        token = page.get("nextToken")
        if not token:
            return out


def _settled_points(ctx, sw, asset_id: str, prop_id: str, start: int, end: int, stamp: int) -> list:
    """The history once it holds a point at ``stamp`` and three reads in a row agree."""
    deadline = time.monotonic() + _time_for(ctx, 180.0)
    agreeing, last = 0, None
    while True:
        seen = _points(sw, asset_id, prop_id, start, end)
        agreeing = agreeing + 1 if seen == last else 1
        last = seen
        if agreeing >= 3 and any(at == stamp for at, _ in seen):
            return seen
        assert time.monotonic() < deadline, f"history never settled with a point at {stamp}; last read {seen!r}"
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A transform reading an attribute computes each point with the attribute value current when its
    measurement arrives: a new attribute value adds no point and leaves earlier points unchanged.

    Reference: https://docs.aws.amazon.com/iot-sitewise/latest/userguide/transforms.html
    """
    sw = ctx.client("iotsitewise")
    created = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-gain-model-"),
        assetModelProperties=[
            {"name": "gain", "dataType": "DOUBLE", "type": {"attribute": {"defaultValue": str(_GAIN_DEFAULT)}}},
            {"name": "raw_signal", "dataType": "DOUBLE", "type": {"measurement": {}}},
            {"name": "scaled_signal", "dataType": "DOUBLE", "type": {"transform": {
                "expression": "signal * k",
                "variables": [
                    {"name": "signal", "value": {"propertyId": "raw_signal"}},
                    {"name": "k", "value": {"propertyId": "gain"}},
                ],
            }}},
        ],
        tags={"sim2real": CHECK},
    )
    model_id = created["assetModelId"]
    ctx.on_cleanup(lambda mid=model_id: _purge_model(sw, mid))
    _shape_ok(model_id, "assetModelId")
    model = _ready(ctx, lambda: sw.describe_asset_model(assetModelId=model_id), "assetModelStatus", "asset model")
    ids = {p["name"]: _shape_ok(p["id"], f"the {p['name']} property id") for p in model["assetModelProperties"]}
    assert sorted(ids) == ["gain", "raw_signal", "scaled_signal"], f"the model describes {sorted(ids)!r}"
    assert len(set(ids.values())) == 3, "two of the model's properties share an id"

    asset_id = sw.create_asset(assetName=ctx.unique_name("sim2real-gain-asset-"), assetModelId=model_id,
                               tags={"sim2real": CHECK})["assetId"]
    ctx.on_cleanup(lambda aid=asset_id: _purge_asset(sw, aid))
    _shape_ok(asset_id, "assetId")
    asset = _ready(ctx, lambda: sw.describe_asset(assetId=asset_id), "assetStatus", "asset")

    first_at = int(asset["assetCreationDate"].timestamp()) + 1
    gain_at = max(int(time.time()), first_at + 2)
    second_at = gain_at + 2

    def write(entry_id: str, prop: str, value: float, at: int) -> None:
        put = sw.batch_put_asset_property_value(entries=[{
            "entryId": entry_id, "assetId": asset_id, "propertyId": ids[prop],
            "propertyValues": [
                {"value": {"doubleValue": value}, "timestamp": {"timeInSeconds": at}, "quality": "GOOD"}],
        }])
        assert put["errorEntries"] == [], f"writing {prop} was refused: {put['errorEntries']!r}"

    start, end = first_at - 1, second_at
    write("first", "raw_signal", _FIRST_READING, first_at)
    before = _settled_points(ctx, sw, asset_id, ids["scaled_signal"], start, end, first_at)
    assert before == [(first_at, _FIRST_READING * _GAIN_DEFAULT)], (
        f"with the default gain the transform served {before!r}"
    )

    write("regain", "gain", _GAIN_NEW, gain_at)
    # The second reading is sent only once the new gain is readable, so it arrives after the change.
    deadline = time.monotonic() + _time_for(ctx, 120.0)
    while True:
        gain = sw.get_asset_property_value(assetId=asset_id, propertyId=ids["gain"])["propertyValue"]
        if gain["value"] == {"doubleValue": _GAIN_NEW}:
            break
        assert time.monotonic() < deadline, f"the gain attribute still reads {gain!r}"
        time.sleep(2)
    assert gain["timestamp"]["timeInSeconds"] == gain_at, f"the gain attribute read back {gain!r}"
    # An early sample only; the final history below grades that the change added and rewrote no point.
    unchanged = _settled_points(ctx, sw, asset_id, ids["scaled_signal"], start, end, first_at)
    assert unchanged == before, f"the gain change alone altered the transform history to {unchanged!r}"

    write("second", "raw_signal", _SECOND_READING, second_at)
    after = _settled_points(ctx, sw, asset_id, ids["scaled_signal"], start, end, second_at)
    assert [at for at, _ in after] == [first_at, second_at], (
        f"the transform history holds points at {[at for at, _ in after]!r}, expected only {first_at} and {second_at}"
    )
    assert after[0][1] == _FIRST_READING * _GAIN_DEFAULT, (
        f"once the later point was served, the earlier point read {after[0][1]!r}, "
        f"not its default-gain value {_FIRST_READING * _GAIN_DEFAULT!r}"
    )
    expected = [(first_at, _FIRST_READING * _GAIN_DEFAULT), (second_at, _SECOND_READING * _GAIN_NEW)]
    assert after == expected, f"after the gain change the transform history was {after!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
