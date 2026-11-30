"""batch-get-asset-property-value-rejects-unbound-alias-until-bound."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-asset-property-value-rejects-unbound-alias-until-bound"
GROUP = "data-plane"
SERVICES = ["iotsitewise"]

_NOT_FOUND = "ResourceNotFoundException"


def _settle(read, ready, what, budget_s=240.0):
    """Re-read until ``ready`` holds for the answer; raise naming ``what`` and the last answer."""
    stop = time.monotonic() + budget_s
    while True:
        answer = read()
        if ready(answer):
            return answer
        if time.monotonic() > stop:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last answer {answer!r}")
        time.sleep(2.0)


def _undo(delete, *gone_codes):
    """A teardown that treats only ``gone_codes`` as already deleted and raises on anything else."""

    def call():
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _asset_present(sw, asset_id):
    try:
        sw.describe_asset(assetId=asset_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == _NOT_FOUND:
            return False
        raise
    return True


def _assert_not_found(entry, echoed, when):
    """The entry is refused as not found, its message naming the property and echoing ``echoed``."""
    code, message = entry["errorCode"], entry["errorMessage"]
    assert code == _NOT_FOUND, f"entry {entry['entryId']!r} {when} refused with {code!r}, expected {_NOT_FOUND!r}"
    assert message.startswith("Property not found ("), (
        f"entry {entry['entryId']!r} {when} message {message!r} does not start with 'Property not found ('"
    )
    absent = [value for value in echoed if value not in message]
    assert not absent, f"entry {entry['entryId']!r} {when} message {message!r} does not echo {absent!r}"


def _by_id(entries):
    return {e["entryId"]: e for e in entries}


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A latest-value batch refuses each entry naming an unknown asset, property or alias by entryId,
    answering the rest, and the same alias entry is answered once the alias is bound to the property.

    Reference: https://docs.aws.amazon.com/iot-sitewise/latest/APIReference/API_BatchGetAssetPropertyValue.html
    """
    sw = ctx.client("iotsitewise")

    model_id = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-behav-swval-model-"),
        assetModelProperties=[{"name": "Pressure", "dataType": "DOUBLE", "type": {"measurement": {}}}],
        tags={"sim2real": CHECK},
    )["assetModelId"]
    ctx.on_cleanup(_undo(lambda: sw.delete_asset_model(assetModelId=model_id), _NOT_FOUND))
    model_state = _settle(
        lambda: sw.describe_asset_model(assetModelId=model_id)["assetModelStatus"]["state"],
        lambda s: s in ("ACTIVE", "FAILED"),
        "asset model terminal state",
    )
    assert model_state == "ACTIVE", f"asset model ended {model_state!r}, expected 'ACTIVE'"

    asset_id = sw.create_asset(
        assetName=ctx.unique_name("sim2real-behav-swval-asset-"),
        assetModelId=model_id,
        tags={"sim2real": CHECK},
    )["assetId"]

    def drop_asset(aid=asset_id):
        _undo(lambda: sw.delete_asset(assetId=aid), _NOT_FOUND)()
        # The model can only be deleted once no asset of it remains.
        _settle(lambda: _asset_present(sw, aid), lambda present: not present, "asset deletion", 180.0)

    ctx.on_cleanup(drop_asset)
    asset = _settle(
        lambda: sw.describe_asset(assetId=asset_id),
        lambda a: a["assetStatus"]["state"] in ("ACTIVE", "FAILED"),
        "asset terminal state",
    )
    assert asset["assetStatus"]["state"] == "ACTIVE", f"asset ended {asset['assetStatus']!r}"
    property_id = asset["assetProperties"][0]["id"]

    newest = int(time.time()) - 120
    written = sw.batch_put_asset_property_value(
        entries=[
            {
                "entryId": "seed",
                "assetId": asset_id,
                "propertyId": property_id,
                "propertyValues": [
                    {"value": {"doubleValue": 40.5}, "timestamp": {"timeInSeconds": newest - 30}, "quality": "GOOD"},
                    {"value": {"doubleValue": 41.25}, "timestamp": {"timeInSeconds": newest}, "quality": "GOOD"},
                ],
            }
        ]
    )
    assert written["errorEntries"] == [], f"seed write refused: {written['errorEntries']!r}"

    missing_asset = str(uuid.uuid4())
    missing_property = str(uuid.uuid4())
    alias = f"/sim2real/{ctx.unique_name('plant')}/line-4/pressure"
    batch = [
        {"entryId": "known", "assetId": asset_id, "propertyId": property_id},
        {"entryId": "ghost-asset", "assetId": missing_asset, "propertyId": property_id},
        {"entryId": "ghost-property", "assetId": asset_id, "propertyId": missing_property},
        {"entryId": "by-alias", "propertyAlias": alias},
    ]
    # Each refusal names the property it could not find, echoing the ids or alias the entry sent.
    expected_refusals = {
        "ghost-asset": (property_id, missing_asset),
        "ghost-property": (missing_property, asset_id),
        "by-alias": (alias,),
    }

    first = _settle(
        lambda: sw.batch_get_asset_property_value(entries=batch),
        lambda r: any(e["entryId"] == "known" for e in r["successEntries"]),
        "latest value of the written property",
    )
    answered = _by_id(first["successEntries"])
    refused = _by_id(first["errorEntries"])
    assert set(answered) == {"known"}, f"answered entries {sorted(answered)!r}, expected only 'known'"
    latest = answered["known"]["assetPropertyValue"]
    assert latest["value"] == {"doubleValue": 41.25}, f"latest value {latest['value']!r}, expected 41.25"
    assert latest["timestamp"]["timeInSeconds"] == newest, (
        f"latest timestamp {latest['timestamp']!r}, expected timeInSeconds {newest}"
    )
    assert set(refused) == set(expected_refusals), (
        f"refused entries {sorted(refused)!r}, expected {sorted(expected_refusals)!r}"
    )
    for entry_id in expected_refusals:
        _assert_not_found(refused[entry_id], expected_refusals[entry_id], "before binding")
    assert first["skippedEntries"] == [], f"skippedEntries {first['skippedEntries']!r}, expected []"

    sw.update_asset_property(assetId=asset_id, propertyId=property_id, propertyAlias=alias)
    bound = _settle(
        lambda: sw.describe_asset(assetId=asset_id),
        lambda a: a["assetStatus"]["state"] in ("ACTIVE", "FAILED"),
        "asset terminal state after binding the alias",
    )
    assert bound["assetStatus"]["state"] == "ACTIVE", f"asset ended {bound['assetStatus']!r} after the alias update"
    aliases = {p["id"]: p.get("alias") for p in bound["assetProperties"]}
    assert aliases.get(property_id) == alias, f"property alias reads {aliases.get(property_id)!r}, expected {alias!r}"

    second = _settle(
        lambda: sw.batch_get_asset_property_value(entries=batch),
        lambda r: any(e["entryId"] == "by-alias" for e in r["successEntries"]),
        "the alias entry answered after binding",
    )
    answered = _by_id(second["successEntries"])
    refused = _by_id(second["errorEntries"])
    assert set(answered) == {"known", "by-alias"}, f"answered entries {sorted(answered)!r} after binding"
    assert answered["by-alias"]["assetPropertyValue"] == answered["known"]["assetPropertyValue"], (
        f"alias read {answered['by-alias']['assetPropertyValue']!r} differs from the property's "
        f"{answered['known']['assetPropertyValue']!r}"
    )
    assert set(refused) == {"ghost-asset", "ghost-property"}, (
        f"refused entries after binding {sorted(refused)!r}, expected the two unknown ids only"
    )
    for entry_id in ("ghost-asset", "ghost-property"):
        _assert_not_found(refused[entry_id], expected_refusals[entry_id], "after binding")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
