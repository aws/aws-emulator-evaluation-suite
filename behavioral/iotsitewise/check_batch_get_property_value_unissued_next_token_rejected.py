"""batch-get-property-value-unissued-next-token-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-property-value-unissued-next-token-rejected"
GROUP = "data-plane"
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
    """BatchGetAssetPropertyValue refuses a pattern-valid nextToken it never issued, while the
    same entries without a token return the value just written.
    """
    sw = ctx.client("iotsitewise")
    model = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-token-model-"),
        assetModelDescription="sim2real unissued token",
        assetModelProperties=[
            {"name": "Level", "dataType": "DOUBLE", "unit": "m", "type": {"measurement": {}}},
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
    level_id = _uuid(described["assetModelProperties"][0]["id"], "property")
    asset = sw.create_asset(
        assetName=ctx.unique_name("sim2real-token-asset-"),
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

    stamp = int(time.time()) - 30
    put = sw.batch_put_asset_property_value(entries=[{
        "entryId": "level",
        "assetId": asset_id,
        "propertyId": level_id,
        "propertyValues": [{
            "value": {"doubleValue": 3.5},
            "timestamp": {"timeInSeconds": stamp, "offsetInNanos": 0},
            "quality": "GOOD",
        }],
    }])
    assert put["errorEntries"] == [], f"write refused: {put['errorEntries']!r}"

    entries = [{"entryId": "level", "assetId": asset_id, "propertyId": level_id}]
    deadline = time.monotonic() + 120
    while True:
        control = sw.batch_get_asset_property_value(entries=entries)
        hits = [e for e in control["successEntries"] if e.get("assetPropertyValue")]
        if hits:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the written value never became readable: {control!r}")
        time.sleep(2)
    assert hits[0]["assetPropertyValue"]["value"].get("doubleValue") == 3.5, (
        f"control read returned {hits[0]!r}, expected 3.5"
    )
    assert "nextToken" not in control, f"a one-entry read issued a nextToken: {control!r}"

    try:
        refused = sw.batch_get_asset_property_value(entries=entries, nextToken="c2ltMnJlYWxub3Rva2Vu")
    except ClientError as exc:
        err = exc.response["Error"]
    else:
        raise AssertionError(f"a never-issued nextToken was accepted: {refused!r}")
    assert (err["Code"], err.get("Message")) == ("InvalidRequestException", "Invalid next token provided"), (
        f"never-issued nextToken gave {(err['Code'], err.get('Message'))!r}"
    )

    again = sw.batch_get_asset_property_value(entries=entries)
    vals = [e["assetPropertyValue"]["value"].get("doubleValue") for e in again["successEntries"]
            if e.get("assetPropertyValue")]
    assert vals == [3.5], f"after the refusal the tokenless read returned {vals!r}, expected [3.5]"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
