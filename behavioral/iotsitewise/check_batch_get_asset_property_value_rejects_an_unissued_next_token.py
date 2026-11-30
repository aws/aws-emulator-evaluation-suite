"""batch-get-asset-property-value-rejects-an-unissued-next-token."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-asset-property-value-rejects-an-unissued-next-token"
GROUP = "pagination"
SERVICES = ["iotsitewise"]
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

_FORGED_TOKEN = "c2ltMnJlYWxuZXZlcmlzc3VlZA=="
_READING = 47.25


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises AssertionError instead."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _until(read, done, what: str, ctx, cap_s: float = 180.0):
    """Poll ``read()`` until ``done(value)``; raise naming ``what`` once the time is spent."""
    left = ctx.time_left()
    budget = cap_s if left is None else max(5.0, min(cap_s, left - 60.0))
    deadline = time.monotonic() + budget
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget:.0f}s; last read {value!r}")
        time.sleep(2)


def _remove(delete, describe, wait_s: float):
    """Delete, then poll ``describe`` until ResourceNotFoundException; other errors raise.

    ``wait_s`` keeps the asset's and the model's waits together inside the cleanup budget.
    """

    def undo() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        deadline = time.monotonic() + wait_s
        while True:
            try:
                describe()
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            if time.monotonic() > deadline:
                raise AssertionError(f"resource still describable {wait_s:.0f}s after its delete")
            time.sleep(2)

    return undo


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """BatchGetAssetPropertyValue accepts only a nextToken it issued: a forged token is refused
    with InvalidRequestException, and the same entries without it still read the stored value.
    """
    sw = ctx.client("iotsitewise")

    model_id = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-bgv-model-"),
        assetModelDescription="sim2real latest-value paging",
        assetModelProperties=[
            {"name": "FlowRate", "dataType": "DOUBLE", "unit": "l/s", "type": {"measurement": {}}}
        ],
        tags={"sim2real": CHECK},
    )["assetModelId"]
    ctx.on_cleanup(_remove(
        lambda: sw.delete_asset_model(assetModelId=model_id),
        lambda: sw.describe_asset_model(assetModelId=model_id),
        wait_s=20,
    ))
    assert _UUID.match(model_id), f"CreateAssetModel returned assetModelId {model_id!r}, not a UUID"
    state = _until(
        lambda: sw.describe_asset_model(assetModelId=model_id)["assetModelStatus"]["state"],
        lambda s: s in ("ACTIVE", "FAILED"), "asset model settled", ctx,
    )
    assert state == "ACTIVE", f"asset model settled in {state!r}, expected ACTIVE"

    asset_id = sw.create_asset(
        assetName=ctx.unique_name("sim2real-bgv-asset-"),
        assetModelId=model_id,
        tags={"sim2real": CHECK},
    )["assetId"]
    ctx.on_cleanup(_remove(
        lambda: sw.delete_asset(assetId=asset_id),
        lambda: sw.describe_asset(assetId=asset_id),
        wait_s=30,
    ))
    assert _UUID.match(asset_id), f"CreateAsset returned assetId {asset_id!r}, not a UUID"
    asset = _until(
        lambda: sw.describe_asset(assetId=asset_id),
        lambda a: a["assetStatus"]["state"] in ("ACTIVE", "FAILED"), "asset settled", ctx,
    )
    assert asset["assetStatus"]["state"] == "ACTIVE", f"asset settled in {asset['assetStatus']!r}"
    prop_id = asset["assetProperties"][0]["id"]
    assert _UUID.match(prop_id), f"DescribeAsset returned property id {prop_id!r}, not a UUID"

    stamp = int(time.time()) - 30
    put = sw.batch_put_asset_property_value(entries=[{
        "entryId": "flow",
        "assetId": asset_id,
        "propertyId": prop_id,
        "propertyValues": [{
            "value": {"doubleValue": _READING},
            "timestamp": {"timeInSeconds": stamp, "offsetInNanos": 0},
            "quality": "GOOD",
        }],
    }])
    assert put["errorEntries"] == [], f"the write was refused: {put['errorEntries']!r}"

    entries = [{"entryId": "latest", "assetId": asset_id, "propertyId": prop_id}]

    def stored(resp) -> bool:
        ok = resp["successEntries"]
        return bool(ok) and "assetPropertyValue" in ok[0]

    control = _until(lambda: sw.batch_get_asset_property_value(entries=entries), stored,
                     "the written value readable", ctx)
    value = control["successEntries"][0]["assetPropertyValue"]
    assert value["value"].get("doubleValue") == _READING, f"latest value read back {value!r}"
    assert value["timestamp"]["timeInSeconds"] == stamp, f"latest timestamp read back {value!r}"
    assert "nextToken" not in control, "a one-entry batch handed back a nextToken"

    got = _refusal(lambda: sw.batch_get_asset_property_value(
        entries=entries, nextToken=_FORGED_TOKEN))
    assert got == ("InvalidRequestException", "Invalid next token provided"), f"a forged nextToken gave {got!r}"

    again = sw.batch_get_asset_property_value(entries=entries)
    assert [e["entryId"] for e in again["successEntries"]] == ["latest"], (
        f"the same batch without the token answered {again!r}"
    )
    assert again["successEntries"][0]["assetPropertyValue"] == value, (
        f"the stored value changed after a refused read: {again['successEntries'][0]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
