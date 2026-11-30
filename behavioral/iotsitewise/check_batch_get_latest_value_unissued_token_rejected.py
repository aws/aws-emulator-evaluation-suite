"""batch-get-latest-value-unissued-token-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-latest-value-unissued-token-rejected"
GROUP = "pagination"
SERVICES = ["iotsitewise"]

# well-formed for the token pattern, but never issued by the service
_FORGED = "bGF0ZXN0LXZhbHVlLXRva2VuLWZhYnJpY2F0ZWQ="


def _until(read, ok, *, what: str, budget_s: float = 240.0):
    """Re-read until ``ok(value)``; the wait backs off from 2 s and raises when the budget ends."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 12.0)


def _refusal_of(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` meets; an accepted call raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted where a refusal was expected: {answer!r}")


def _delete_if_present(sw, undo) -> bool:
    """Run ``undo``; False when the resource was already gone, any other error raises."""
    try:
        undo()
    except sw.exceptions.ResourceNotFoundException:
        return False
    return True


def _asset_state(sw, asset_id):
    try:
        return sw.describe_asset(assetId=asset_id)["assetStatus"]["state"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "ABSENT"
        raise


def _gauge(ctx, sw) -> tuple[str, str]:
    """An ACTIVE asset with one DOUBLE measurement: (asset id, property id)."""
    model_id = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-gauge-model-"),
        assetModelProperties=[{"name": "Reading", "dataType": "DOUBLE",
                               "type": {"measurement": {}}}],
        tags={"sim2real": CHECK},
    )["assetModelId"]
    ctx.on_cleanup(lambda m=model_id: _delete_if_present(
        sw, lambda: sw.delete_asset_model(assetModelId=m)))
    model_state = _until(
        lambda: sw.describe_asset_model(assetModelId=model_id)["assetModelStatus"]["state"],
        lambda s: s in ("ACTIVE", "FAILED"), what="asset model terminal state")
    assert model_state == "ACTIVE", f"asset model settled in {model_state!r}, expected ACTIVE"

    asset_id = sw.create_asset(
        assetName=ctx.unique_name("sim2real-gauge-"), assetModelId=model_id,
        tags={"sim2real": CHECK},
    )["assetId"]

    def _drop(a=asset_id):
        if _delete_if_present(sw, lambda: sw.delete_asset(assetId=a)):
            # the model refuses deletion while one of its assets still exists
            _until(lambda: _asset_state(sw, a), lambda s: s == "ABSENT", what="asset deletion")

    ctx.on_cleanup(_drop)
    state = _until(lambda: _asset_state(sw, asset_id), lambda s: s in ("ACTIVE", "FAILED"),
                   what="asset terminal state")
    assert state == "ACTIVE", f"asset settled in {state!r}, expected ACTIVE"
    return asset_id, sw.describe_asset(assetId=asset_id)["assetProperties"][0]["id"]


def _latest(resp) -> dict:
    return {e["entryId"]: (e["assetPropertyValue"]["timestamp"]["timeInSeconds"],
                           e["assetPropertyValue"]["value"]["doubleValue"])
            for e in resp["successEntries"] if "assetPropertyValue" in e}


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """BatchGetAssetPropertyValue answers two entries on one page with no nextToken, refuses a
    forged nextToken with InvalidRequestException, and a later tokenless read of the same entries
    still returns the latest written value.
    """
    sw = ctx.client("iotsitewise")
    asset_id, prop_id = _gauge(ctx, sw)

    now = int(time.time())
    older, newer = (now - 300, 12.5), (now - 120, 17.5)
    put = sw.batch_put_asset_property_value(entries=[{
        "entryId": "reading", "assetId": asset_id, "propertyId": prop_id,
        "propertyValues": [
            {"value": {"doubleValue": v}, "timestamp": {"timeInSeconds": t}, "quality": "GOOD"}
            for t, v in (older, newer)],
    }])
    assert put["errorEntries"] == [], f"the write reported per-entry errors: {put['errorEntries']!r}"

    entries = [{"entryId": "a", "assetId": asset_id, "propertyId": prop_id},
               {"entryId": "b", "assetId": asset_id, "propertyId": prop_id}]
    want = {"a": newer, "b": newer}
    control = _until(lambda: sw.batch_get_asset_property_value(entries=entries),
                     lambda r: _latest(r) == want, what="latest value visible for both entries")
    assert control["errorEntries"] == [], f"control read reported {control['errorEntries']!r}"
    assert "nextToken" not in control, f"two entries fit one page, yet a token came: {control!r}"

    got = _refusal_of(lambda: sw.batch_get_asset_property_value(entries=entries,
                                                                nextToken=_FORGED))
    assert got == ("InvalidRequestException", "Invalid next token provided"), (
        f"an unissued nextToken was refused as {got!r}"
    )

    after = sw.batch_get_asset_property_value(entries=entries)
    assert _latest(after) == want, (
        f"after the refusal the latest values were {_latest(after)!r}, expected {want!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
