"""get-asset-property-value-history-rejects-an-alias-beside-both-ids."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-asset-property-value-history-rejects-an-alias-beside-both-ids"
GROUP = "data-plane"
SERVICES = ["iotsitewise"]

_ALL_THREE = (
    "Either an alias can be provided OR both property ID and asset ID. "
    "All three cannot be provided."
)
_HALF_ID = (
    "Both property ID and asset ID are required. "
    "Alternatively, an alias must be provided if the IDs are absent."
)


def _await_state(describe, key, target, budget_s=120.0):
    """Read until ``describe()[key]['state'] == target``; raise past the budget."""
    deadline = time.monotonic() + budget_s
    while True:
        current = describe()[key]["state"]
        if current == target:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{key} is {current!r} after {budget_s}s, wanted {target!r}")
        time.sleep(2)


def _remove(delete, describe, budget_s=50.0):
    """Delete and wait until the describe call answers ResourceNotFoundException."""
    try:
        delete()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            describe()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("still describable after delete")
        time.sleep(2)


def _rejected(call):
    """The refusal ``call`` draws, as (code, message); raise if it succeeds instead."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, got a success: {answer!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """History is addressed by an alias alone or by asset and property id together: both forms
    read the same values, while all three together, or an asset id alone, are refused.
    """
    sw = ctx.client("iotsitewise")
    model_id = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-hid-model-"),
        assetModelProperties=[{"name": "Flow", "dataType": "DOUBLE", "type": {"measurement": {}}}],
        tags={"sim2real": CHECK},
    )["assetModelId"]
    ctx.on_cleanup(lambda m=model_id: _remove(
        lambda: sw.delete_asset_model(assetModelId=m),
        lambda: sw.describe_asset_model(assetModelId=m)))
    _await_state(lambda: sw.describe_asset_model(assetModelId=model_id),
                 "assetModelStatus", "ACTIVE")
    prop_id = sw.describe_asset_model(assetModelId=model_id)["assetModelProperties"][0]["id"]

    asset_id = sw.create_asset(
        assetName=ctx.unique_name("sim2real-hid-asset-"), assetModelId=model_id,
        tags={"sim2real": CHECK},
    )["assetId"]
    ctx.on_cleanup(lambda a=asset_id: _remove(
        lambda: sw.delete_asset(assetId=a), lambda: sw.describe_asset(assetId=a)))
    _await_state(lambda: sw.describe_asset(assetId=asset_id), "assetStatus", "ACTIVE")

    alias = "/" + ctx.unique_name("sim2real-hid-") + "/flow"
    sw.update_asset_property(assetId=asset_id, propertyId=prop_id, propertyAlias=alias)

    start = int(time.time()) - 900
    points = [(start + 30 * i, 4.0 + i) for i in range(3)]
    put = sw.batch_put_asset_property_value(entries=[{
        "entryId": "flow",
        "assetId": asset_id,
        "propertyId": prop_id,
        "propertyValues": [
            {"value": {"doubleValue": v}, "timestamp": {"timeInSeconds": t}, "quality": "GOOD"}
            for t, v in points
        ],
    }])
    assert put["errorEntries"] == [], f"ingest reported errors: {put['errorEntries']!r}"
    window = {"startDate": start - 10, "endDate": start + 100}

    def values(**ident):
        page = sw.get_asset_property_value_history(**ident, **window)
        return [(p["timestamp"]["timeInSeconds"], p["value"]["doubleValue"])
                for p in page["assetPropertyValueHistory"]]

    # Ingested values become queryable asynchronously.
    deadline = time.monotonic() + 90
    while True:
        by_ids = values(assetId=asset_id, propertyId=prop_id)
        if len(by_ids) == len(points) or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert by_ids == points, f"reading by asset and property id gave {by_ids!r}, wanted {points!r}"

    # The alias binds to the property asynchronously; until then it names no property.
    deadline = time.monotonic() + 90
    while True:
        try:
            by_alias = values(propertyAlias=alias)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            by_alias = None
        if by_alias == points:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"reading by the property's alias still gave {by_alias!r}")
        time.sleep(2)
    assert by_alias == points, f"reading by the property's alias gave {by_alias!r}"

    got = _rejected(lambda: values(assetId=asset_id, propertyId=prop_id, propertyAlias=alias))
    assert got == ("InvalidRequestException", _ALL_THREE), (
        f"naming the alias beside both ids was answered {got!r}")

    got = _rejected(lambda: values(assetId=asset_id))
    assert got == ("InvalidRequestException", _HALF_ID), (
        f"naming an asset id with no property id was answered {got!r}")

    got = _rejected(lambda: values())
    assert got == ("InvalidRequestException", _HALF_ID), (
        f"naming no property at all was answered {got!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
