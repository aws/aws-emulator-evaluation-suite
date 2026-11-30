"""batch-get-asset-property-value-history-rejects-duplicate-ids-and-a-17th-entry."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-asset-property-value-history-rejects-duplicate-ids-and-a-17th-entry"
GROUP = "data-plane"
SERVICES = ["iotsitewise"]


def _reach(read, part, state, budget_s=120.0):
    """Poll until ``read()[part]['state']`` equals ``state``; raise when time is up."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = read()[part]["state"]
        if seen == state:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{part} remained {seen!r} instead of {state!r}")
        time.sleep(2)


def _purge(delete, read, budget_s=50.0):
    """Delete, then poll until reads answer ResourceNotFoundException."""
    try:
        delete()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("resource still present after its delete")
        time.sleep(2)


def _denial(send):
    """Return (code, message) from the refused ``send()``; a success is itself a failure."""
    try:
        reply = send()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request should have been refused; it returned {reply!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A batch history read takes at most 16 entries with distinct entry ids: 16 distinct entries
    each return the history, while a 17th entry or a repeated entry id refuses the whole request.
    """
    sw = ctx.client("iotsitewise")
    model_id = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-blim-model-"),
        assetModelProperties=[
            {"name": "Torque", "dataType": "DOUBLE", "type": {"measurement": {}}}
        ],
        tags={"sim2real": CHECK},
    )["assetModelId"]
    ctx.on_cleanup(lambda m=model_id: _purge(
        lambda: sw.delete_asset_model(assetModelId=m),
        lambda: sw.describe_asset_model(assetModelId=m)))
    _reach(lambda: sw.describe_asset_model(assetModelId=model_id), "assetModelStatus", "ACTIVE")
    prop_id = sw.describe_asset_model(assetModelId=model_id)["assetModelProperties"][0]["id"]

    asset_id = sw.create_asset(
        assetName=ctx.unique_name("sim2real-blim-asset-"), assetModelId=model_id,
        tags={"sim2real": CHECK},
    )["assetId"]
    ctx.on_cleanup(lambda a=asset_id: _purge(
        lambda: sw.delete_asset(assetId=a), lambda: sw.describe_asset(assetId=a)))
    _reach(lambda: sw.describe_asset(assetId=asset_id), "assetStatus", "ACTIVE")

    stamp = int(time.time()) - 480
    put = sw.batch_put_asset_property_value(entries=[{
        "entryId": "torque",
        "assetId": asset_id,
        "propertyId": prop_id,
        "propertyValues": [{"value": {"doubleValue": 87.25},
                            "timestamp": {"timeInSeconds": stamp}, "quality": "GOOD"}],
    }])
    assert put["errorEntries"] == [], f"ingest reported errors: {put['errorEntries']!r}"
    target = {"assetId": asset_id, "propertyId": prop_id,
              "startDate": stamp - 10, "endDate": stamp + 10}
    # Ingested values become queryable asynchronously.
    deadline = time.monotonic() + 90
    while True:
        one = sw.get_asset_property_value_history(**target)["assetPropertyValueHistory"]
        if one or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert [p["value"]["doubleValue"] for p in one] == [87.25], f"history read gave {one!r}"

    def entries(n):
        return [{"entryId": f"probe-{i:02d}", **target} for i in range(n)]

    def pause():
        # fixed-wait: history entries per asset property are capped at 30 per second
        time.sleep(1.5)

    sixteen = sw.batch_get_asset_property_value_history(entries=entries(16))
    answered = {e["entryId"]: [p["value"]["doubleValue"] for p in e["assetPropertyValueHistory"]]
                for e in sixteen["successEntries"]}
    assert answered == {f"probe-{i:02d}": [87.25] for i in range(16)}, (
        f"16 distinct entries were answered {answered!r}; errors {sixteen['errorEntries']!r}")

    pause()
    got = _denial(lambda: sw.batch_get_asset_property_value_history(entries=entries(17)))
    assert got == ("InvalidRequestException",
                   "Limit has been reached. Maximum allowed limit is 16 entries per request."), (
        f"17 entries were answered {got!r}")

    pause()
    twins = entries(2)
    twins[1]["entryId"] = twins[0]["entryId"]
    got = _denial(lambda: sw.batch_get_asset_property_value_history(entries=twins))
    assert got == ("InvalidRequestException", "Entry Id is not unique"), (
        f"a repeated entry id was answered {got!r}")

    twins[1]["entryId"] = "probe-distinct"
    fixed = sw.batch_get_asset_property_value_history(entries=twins)
    repaired = {e["entryId"]: [p["value"]["doubleValue"] for p in e["assetPropertyValueHistory"]]
                for e in fixed["successEntries"]}
    assert repaired == {"probe-00": [87.25], "probe-distinct": [87.25]}, (
        f"the same pair with distinct ids answered {repaired!r}")
    assert fixed["errorEntries"] == [], (
        f"the same pair with distinct ids reported errors {fixed['errorEntries']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
