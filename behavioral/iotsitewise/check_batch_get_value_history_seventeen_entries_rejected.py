"""batch-get-value-history-seventeen-entries-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-value-history-seventeen-entries-rejected"
GROUP = "limits"
SERVICES = ["iotsitewise"]


_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _uuid(value: str, label: str) -> str:
    """Return ``value`` once it has the lowercase UUID shape IoT SiteWise issues for ids."""
    assert isinstance(value, str) and _UUID.fullmatch(value), f"{label} id was not a UUID: {value!r}"
    return value


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _settle(read, field: str, label: str, budget_s: float = 240.0):
    """Poll ``read()`` until ``[field]['state']`` is ACTIVE; FAILED or the budget raises."""
    deadline = time.monotonic() + budget_s
    while True:
        body = read()
        state = body[field]["state"]
        if state == "ACTIVE":
            return body
        if state == "FAILED":
            raise AssertionError(f"{label} settled FAILED: {body[field].get('error')!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"{label} still {state!r} after {budget_s}s")
        time.sleep(2)


def _gone(read, label: str, budget_s: float = 180.0) -> None:
    """Poll ``read()`` until it raises ResourceNotFoundException."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"{label} still readable {budget_s}s after its delete")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """BatchGetAssetPropertyValueHistory accepts its documented maximum of 16 entries and refuses
    17 with InvalidRequestException, while the 16-entry read returns the written point per entry.
    """
    sw = ctx.client("iotsitewise")
    model = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-cap-model-"),
        assetModelDescription="sim2real history entry cap",
        assetModelProperties=[
            {"name": "Voltage", "dataType": "DOUBLE", "unit": "V", "type": {"measurement": {}}},
        ],
        tags={"sim2real": CHECK},
    )
    model_id = _uuid(model["assetModelId"], "asset model")
    ctx.on_cleanup(_teardown(
        lambda mid=model_id: (
            sw.delete_asset_model(assetModelId=mid),
            _gone(lambda: sw.describe_asset_model(assetModelId=mid), "asset model"),
        ),
        "ResourceNotFoundException",
    ))
    described = _settle(
        lambda: sw.describe_asset_model(assetModelId=model_id), "assetModelStatus", "asset model"
    )
    volt_id = _uuid(described["assetModelProperties"][0]["id"], "property")
    asset = sw.create_asset(
        assetName=ctx.unique_name("sim2real-cap-asset-"),
        assetModelId=model_id,
        tags={"sim2real": CHECK},
    )
    asset_id = _uuid(asset["assetId"], "asset")
    ctx.on_cleanup(_teardown(
        lambda aid=asset_id: (
            sw.delete_asset(assetId=aid),
            _gone(lambda: sw.describe_asset(assetId=aid), "asset"),
        ),
        "ResourceNotFoundException",
    ))
    _settle(lambda: sw.describe_asset(assetId=asset_id), "assetStatus", "asset")

    stamp = int(time.time()) - 120
    put = sw.batch_put_asset_property_value(entries=[{
        "entryId": "volt",
        "assetId": asset_id,
        "propertyId": volt_id,
        "propertyValues": [{
            "value": {"doubleValue": 230.0},
            "timestamp": {"timeInSeconds": stamp, "offsetInNanos": 0},
            "quality": "GOOD",
        }],
    }])
    assert put["errorEntries"] == [], f"write refused: {put['errorEntries']!r}"

    def entries(n: int) -> list:
        return [
            {"entryId": f"e{i}", "assetId": asset_id, "propertyId": volt_id,
             "startDate": stamp - 60, "endDate": stamp + 60}
            for i in range(n)
        ]

    deadline = time.monotonic() + 120
    while True:
        at_cap = sw.batch_get_asset_property_value_history(entries=entries(16))
        filled = {e["entryId"] for e in at_cap["successEntries"] if e["assetPropertyValueHistory"]}
        if len(filled) == 16:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"16-entry read never returned the point for every entry: {at_cap!r}")
        time.sleep(2)
    values = {e["assetPropertyValueHistory"][0]["value"].get("doubleValue") for e in at_cap["successEntries"]}
    assert values == {230.0}, f"16-entry read returned values {values!r}, expected only 230.0"

    try:
        over = sw.batch_get_asset_property_value_history(entries=entries(17))
    except ClientError as exc:
        err = exc.response["Error"]
    else:
        raise AssertionError(f"17 entries were accepted: {len(over.get('successEntries', []))} answered")
    assert (err["Code"], err.get("Message")) == (
        "InvalidRequestException",
        "Limit has been reached. Maximum allowed limit is 16 entries per request.",
    ), (
        f"17 entries gave {(err['Code'], err.get('Message'))!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
