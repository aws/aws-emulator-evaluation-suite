"""get-asset-property-value-history-rejects-a-window-not-opening-before-it-closes."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-asset-property-value-history-rejects-a-window-not-opening-before-it-closes"
GROUP = "data-plane"
SERVICES = ["iotsitewise"]

_WINDOW_MSG = "Start date must be before end date."


def _settle(read, field, want, budget_s=120.0):
    """Poll ``read()[field]['state']`` until it is ``want``; raise when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        state = read()[field]["state"]
        if state == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{field} stayed {state!r}, never reached {want!r}")
        time.sleep(2)


def _delete_and_wait(delete, read, budget_s=50.0):
    """Delete, then poll the reader until it answers ResourceNotFoundException."""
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
            raise AssertionError("resource still readable after its delete")
        time.sleep(2)


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A history query whose startDate is after, or equal to, its endDate is refused; the same
    data stays readable, and a one-second window ending on a reading returns exactly that reading.
    """
    sw = ctx.client("iotsitewise")
    model_id = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-hwin-model-"),
        assetModelProperties=[
            {"name": "Pressure", "dataType": "DOUBLE", "type": {"measurement": {}}}
        ],
        tags={"sim2real": CHECK},
    )["assetModelId"]
    ctx.on_cleanup(lambda m=model_id: _delete_and_wait(
        lambda: sw.delete_asset_model(assetModelId=m),
        lambda: sw.describe_asset_model(assetModelId=m)))
    _settle(lambda: sw.describe_asset_model(assetModelId=model_id), "assetModelStatus", "ACTIVE")
    prop_id = sw.describe_asset_model(assetModelId=model_id)["assetModelProperties"][0]["id"]

    asset_id = sw.create_asset(
        assetName=ctx.unique_name("sim2real-hwin-asset-"), assetModelId=model_id,
        tags={"sim2real": CHECK},
    )["assetId"]
    ctx.on_cleanup(lambda a=asset_id: _delete_and_wait(
        lambda: sw.delete_asset(assetId=a), lambda: sw.describe_asset(assetId=a)))
    _settle(lambda: sw.describe_asset(assetId=asset_id), "assetStatus", "ACTIVE")

    t0 = int(time.time()) - 600
    readings = {t0: 11.5, t0 + 20: 12.5, t0 + 40: 13.5}
    put = sw.batch_put_asset_property_value(entries=[{
        "entryId": "pressure",
        "assetId": asset_id,
        "propertyId": prop_id,
        "propertyValues": [
            {"value": {"doubleValue": v}, "timestamp": {"timeInSeconds": t}, "quality": "GOOD"}
            for t, v in readings.items()
        ],
    }])
    assert put["errorEntries"] == [], f"ingest reported errors: {put['errorEntries']!r}"

    def history(start, end):
        page = sw.get_asset_property_value_history(
            assetId=asset_id, propertyId=prop_id, startDate=start, endDate=end)
        return [(p["timestamp"]["timeInSeconds"], p["value"]["doubleValue"])
                for p in page["assetPropertyValueHistory"]]

    # Ingested values become queryable asynchronously.
    deadline = time.monotonic() + 90
    while True:
        seen = history(t0 - 10, t0 + 50)
        if len(seen) == len(readings) or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert seen == sorted(readings.items()), (
        f"the ordered window returned {seen!r}, expected {sorted(readings.items())!r}")

    got = _refusal(lambda: history(t0 + 50, t0 - 10))
    assert got == ("InvalidRequestException", _WINDOW_MSG), (
        f"a reversed window was answered {got!r}")

    got = _refusal(lambda: history(t0 + 20, t0 + 20))
    assert got == ("InvalidRequestException", _WINDOW_MSG), (
        f"a window opening and closing at the same second was answered {got!r}")

    after = history(t0 - 10, t0 + 50)
    assert after == seen, f"the refused queries changed the stored history: {after!r}"

    narrow = history(t0 + 19, t0 + 20)
    assert narrow == [(t0 + 20, 12.5)], (
        f"the window (t0+19, t0+20] returned {narrow!r}, expected only the reading at t0+20")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
