"""batch-value-history-unknown-asset-entry-rejected."""
from __future__ import annotations

import re
import time
import uuid
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-value-history-unknown-asset-entry-rejected"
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


def _remove_asset(sw, asset_id):
    sw.delete_asset(assetId=asset_id)
    _until(lambda: _vanished(lambda: sw.describe_asset(assetId=asset_id)), bool, "asset deletion")


def _remove_model(sw, model_id):
    sw.delete_asset_model(assetModelId=model_id)
    _until(lambda: _vanished(lambda: sw.describe_asset_model(assetModelId=model_id)), bool,
           "asset model deletion")


def _names_ids(entry, prop_id, asset_id):
    """Assert a per-entry ResourceNotFoundException whose message names both requested ids."""
    assert entry["errorCode"] == "ResourceNotFoundException", (
        f"entry failed with {entry['errorCode']!r}, expected 'ResourceNotFoundException'"
    )
    message = entry["errorMessage"]
    assert isinstance(message, str) and message, f"errorMessage was {message!r}, expected text"
    for what, ident in (("property", prop_id), ("asset", asset_id)):
        assert ident in message, f"errorMessage {message!r} does not name the {what} id"


def _at(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A history entry naming an asset that does not exist fails alone, as a per-entry
    ResourceNotFoundException naming the ids, while its sibling entry still returns its readings.
    """
    sw = ctx.client("iotsitewise")

    model_id = _uuid_id(sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-histerr-model-"),
        assetModelProperties=[{"name": "Level", "dataType": "DOUBLE", "type": {"measurement": {}}}],
        tags={"sim2real": CHECK},
    )["assetModelId"], "assetModelId")
    ctx.on_cleanup(_drop(lambda m=model_id: _remove_model(sw, m), "ResourceNotFoundException"))
    state = _until(
        lambda: sw.describe_asset_model(assetModelId=model_id)["assetModelStatus"]["state"],
        lambda s: s in ("ACTIVE", "FAILED"), "asset model activation")
    assert state == "ACTIVE", f"asset model settled in {state!r}, expected 'ACTIVE'"

    asset_id = _uuid_id(sw.create_asset(
        assetName=ctx.unique_name("sim2real-histerr-asset-"), assetModelId=model_id,
        tags={"sim2real": CHECK},
    )["assetId"], "assetId")
    ctx.on_cleanup(_drop(lambda a=asset_id: _remove_asset(sw, a), "ResourceNotFoundException"))
    state = _until(lambda: sw.describe_asset(assetId=asset_id)["assetStatus"]["state"],
                   lambda s: s in ("ACTIVE", "FAILED"), "asset activation")
    assert state == "ACTIVE", f"asset settled in {state!r}, expected 'ACTIVE'"

    prop_id = _uuid_id(next(p["id"] for p in sw.describe_asset(assetId=asset_id)["assetProperties"]
                            if p["name"] == "Level"), "the Level property id")

    stamp = int(time.time()) - 600
    put = sw.batch_put_asset_property_value(entries=[{
        "entryId": "seed", "assetId": asset_id, "propertyId": prop_id,
        "propertyValues": [{"value": {"doubleValue": 4.5},
                            "timestamp": {"timeInSeconds": stamp, "offsetInNanos": 0},
                            "quality": "GOOD"}],
    }])
    assert put["errorEntries"] == [], f"seeding a reading was refused: {put['errorEntries']!r}"
    window = {"startDate": _at(stamp - 60), "endDate": _at(stamp + 60)}
    _until(
        lambda: sw.get_asset_property_value_history(
            assetId=asset_id, propertyId=prop_id, **window)["assetPropertyValueHistory"],
        lambda got: len(got) == 1, "the seeded reading becoming readable")

    absent_asset = str(uuid.uuid4())
    resp = sw.batch_get_asset_property_value_history(entries=[
        {"entryId": "known", "assetId": asset_id, "propertyId": prop_id, **window},
        {"entryId": "unknown", "assetId": absent_asset, "propertyId": prop_id, **window},
    ])

    errors = {e["entryId"]: e for e in resp["errorEntries"]}
    assert list(errors) == ["unknown"], f"errorEntries named {list(errors)!r}, expected only 'unknown'"
    _names_ids(errors["unknown"], prop_id, absent_asset)
    assert resp["skippedEntries"] == [], f"no entry should be skipped, got {resp['skippedEntries']!r}"

    found = {e["entryId"]: e["assetPropertyValueHistory"] for e in resp["successEntries"]}
    assert list(found) == ["known"], f"successEntries named {list(found)!r}, expected only 'known'"
    got = [(v["timestamp"]["timeInSeconds"], v["value"]["doubleValue"]) for v in found["known"]]
    assert got == [(stamp, 4.5)], f"the known entry returned {got!r}, expected [({stamp}, 4.5)]"

    alone = sw.batch_get_asset_property_value_history(entries=[
        {"entryId": "unknown", "assetId": absent_asset, "propertyId": prop_id, **window},
    ])
    assert alone["successEntries"] == [], (
        f"an unknown asset alone still produced readings: {alone['successEntries']!r}"
    )
    lone = alone["errorEntries"]
    assert [e["entryId"] for e in lone] == ["unknown"], (
        f"an unknown asset alone gave errorEntries {lone!r}"
    )
    _names_ids(lone[0], prop_id, absent_asset)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
