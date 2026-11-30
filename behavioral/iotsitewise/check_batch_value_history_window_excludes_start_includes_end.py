"""batch-value-history-window-excludes-start-includes-end."""
from __future__ import annotations

import re
import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-value-history-window-excludes-start-includes-end"
GROUP = "data-plane"
SERVICES = ["iotsitewise"]

_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _uuid_id(value, what):
    """Return ``value`` after asserting it is the lowercase UUID AWS mints for ``what``."""
    assert isinstance(value, str) and _UUID.fullmatch(value), (
        f"{what} is not a lowercase UUID: {type(value).__name__} of length {len(str(value))}"
    )
    return value


def _drop(undo, *gone_codes):
    """Cleanup that runs ``undo`` and re-raises anything but the resource's own not-found."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return go


def _until(read, done, what, budget_s=240.0):
    """Re-read until ``done`` holds for the answer; raise naming ``what`` and the last answer."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {seen!r}")
        time.sleep(2)


def _vanished(read):
    """True once ``read`` answers ResourceNotFoundException."""
    try:
        read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _model_state(sw, model_id):
    return sw.describe_asset_model(assetModelId=model_id)["assetModelStatus"]["state"]


def _asset_state(sw, asset_id):
    return sw.describe_asset(assetId=asset_id)["assetStatus"]["state"]


def _remove_asset(sw, asset_id):
    sw.delete_asset(assetId=asset_id)
    _until(lambda: _vanished(lambda: sw.describe_asset(assetId=asset_id)), bool, "asset deletion")


def _remove_model(sw, model_id):
    sw.delete_asset_model(assetModelId=model_id)
    _until(lambda: _vanished(lambda: sw.describe_asset_model(assetModelId=model_id)), bool,
           "asset model deletion")


def _at(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc)


def _readings(history):
    return [(v["timestamp"]["timeInSeconds"], v["value"]["doubleValue"]) for v in history]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Each batch history entry reads its own window, startDate exclusive and endDate inclusive,
    in the order the entry asks for, so a reading stamped exactly at startDate is left out.
    """
    sw = ctx.client("iotsitewise")

    model_id = _uuid_id(sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-hist-model-"),
        assetModelProperties=[{"name": "Pressure", "dataType": "DOUBLE", "type": {"measurement": {}}}],
        tags={"sim2real": CHECK},
    )["assetModelId"], "assetModelId")
    ctx.on_cleanup(_drop(lambda m=model_id: _remove_model(sw, m), "ResourceNotFoundException"))
    state = _until(lambda: _model_state(sw, model_id), lambda s: s in ("ACTIVE", "FAILED"),
                   "asset model activation")
    assert state == "ACTIVE", f"asset model settled in {state!r}, expected 'ACTIVE'"

    asset_id = _uuid_id(sw.create_asset(
        assetName=ctx.unique_name("sim2real-hist-asset-"), assetModelId=model_id,
        tags={"sim2real": CHECK},
    )["assetId"], "assetId")
    ctx.on_cleanup(_drop(lambda a=asset_id: _remove_asset(sw, a), "ResourceNotFoundException"))
    state = _until(lambda: _asset_state(sw, asset_id), lambda s: s in ("ACTIVE", "FAILED"),
                   "asset activation")
    assert state == "ACTIVE", f"asset settled in {state!r}, expected 'ACTIVE'"

    prop_id = _uuid_id(next(p["id"] for p in sw.describe_asset(assetId=asset_id)["assetProperties"]
                            if p["name"] == "Pressure"), "the Pressure property id")

    first = int(time.time()) - 900
    stamps = [first, first + 30, first + 60]
    written = [(t, 10.0 * (i + 1)) for i, t in enumerate(stamps)]
    put = sw.batch_put_asset_property_value(entries=[{
        "entryId": "seed",
        "assetId": asset_id,
        "propertyId": prop_id,
        "propertyValues": [
            {"value": {"doubleValue": v}, "timestamp": {"timeInSeconds": t, "offsetInNanos": 0},
             "quality": "GOOD"}
            for t, v in written
        ],
    }])
    assert put["errorEntries"] == [], f"seeding three readings was refused: {put['errorEntries']!r}"

    _until(
        lambda: _readings(sw.get_asset_property_value_history(
            assetId=asset_id, propertyId=prop_id,
            startDate=_at(first - 1), endDate=_at(first + 61))["assetPropertyValueHistory"]),
        lambda got: got == written,
        "the three seeded readings becoming readable",
    )

    resp = sw.batch_get_asset_property_value_history(entries=[
        {"entryId": "edges", "assetId": asset_id, "propertyId": prop_id,
         "startDate": _at(stamps[0]), "endDate": _at(stamps[2])},
        {"entryId": "newest-first", "assetId": asset_id, "propertyId": prop_id,
         "startDate": _at(first - 1), "endDate": _at(first + 61), "timeOrdering": "DESCENDING"},
        {"entryId": "middle-only", "assetId": asset_id, "propertyId": prop_id,
         "startDate": _at(stamps[0]), "endDate": _at(stamps[1])},
    ])

    assert resp["errorEntries"] == [], f"no entry should fail, got {resp['errorEntries']!r}"
    assert resp["skippedEntries"] == [], f"no entry should be skipped, got {resp['skippedEntries']!r}"
    by_entry = {e["entryId"]: _readings(e["assetPropertyValueHistory"]) for e in resp["successEntries"]}
    assert sorted(by_entry) == ["edges", "middle-only", "newest-first"], (
        f"successEntries named {sorted(by_entry)!r}, expected the three requested entry ids"
    )
    assert by_entry["edges"] == written[1:], (
        f"window (first, last] returned {by_entry['edges']!r}; expected {written[1:]!r}, "
        "the reading at startDate excluded and the one at endDate included"
    )
    assert by_entry["newest-first"] == list(reversed(written)), (
        f"DESCENDING entry returned {by_entry['newest-first']!r}, expected {list(reversed(written))!r}"
    )
    assert by_entry["middle-only"] == [written[1]], (
        f"window (first, second] returned {by_entry['middle-only']!r}, expected only {[written[1]]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
