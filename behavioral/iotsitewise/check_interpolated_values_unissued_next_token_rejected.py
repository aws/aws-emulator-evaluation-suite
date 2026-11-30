"""interpolated-values-unissued-next-token-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "interpolated-values-unissued-next-token-rejected"
GROUP = "data-plane"
SERVICES = ["iotsitewise"]

STEP_S = 30
# Fits [A-Za-z0-9+/=]+ but was never returned by an interpolation read.
NEVER_ISSUED = "bm90LWEtcmVhbC1pbnRlcnBvbGF0aW9uLWN1cnNvcg=="


def _rejection(call) -> tuple[str, str]:
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call succeeded where a refusal was expected: {out!r}")


def _delete_and_confirm(delete, read, *, budget_s: float = 40.0) -> None:
    try:
        delete()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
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
            raise AssertionError(f"resource survived its delete for {budget_s}s")
        time.sleep(2)


def _reach_active(read, label: str, *, budget_s: float = 180.0) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        st = read()
        if st["state"] == "ACTIVE":
            return
        if st["state"] == "FAILED":
            raise AssertionError(f"{label} FAILED: {st!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"{label} remained {st['state']!r} past {budget_s}s")
        time.sleep(2)


def _stamps(page: dict) -> list[int]:
    return [v["timestamp"]["timeInSeconds"] for v in page["interpolatedAssetPropertyValues"]]


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """GetInterpolatedAssetPropertyValues refuses a nextToken it never returned, while its own
    token for the same window resumes at the next interval.
    """
    sw = ctx.client("iotsitewise")

    model_id = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-interp-model-"),
        assetModelProperties=[
            {"name": "tankLevel", "dataType": "DOUBLE", "type": {"measurement": {}}}],
        tags={"sim2real": CHECK},
    )["assetModelId"]
    ctx.on_cleanup(lambda mid=model_id: _delete_and_confirm(
        lambda: sw.delete_asset_model(assetModelId=mid),
        lambda: sw.describe_asset_model(assetModelId=mid)))
    _reach_active(lambda: sw.describe_asset_model(assetModelId=model_id)["assetModelStatus"],
                  "asset model")
    prop_id = sw.describe_asset_model(assetModelId=model_id)["assetModelProperties"][0]["id"]

    asset_id = sw.create_asset(
        assetName=ctx.unique_name("sim2real-interp-asset-"), assetModelId=model_id,
        tags={"sim2real": CHECK},
    )["assetId"]
    ctx.on_cleanup(lambda aid=asset_id: _delete_and_confirm(
        lambda: sw.delete_asset(assetId=aid), lambda: sw.describe_asset(assetId=aid)))
    _reach_active(lambda: sw.describe_asset(assetId=asset_id)["assetStatus"], "asset")

    begin = (int(time.time()) - 1800) // 60 * 60
    raw = [(begin + 60 * i, 2.0 * i) for i in range(4)]
    put = sw.batch_put_asset_property_value(entries=[{
        "entryId": "level", "assetId": asset_id, "propertyId": prop_id,
        "propertyValues": [
            {"value": {"doubleValue": v}, "timestamp": {"timeInSeconds": t}, "quality": "GOOD"}
            for t, v in raw],
    }])
    assert put["errorEntries"] == [], f"ingest refused: {put['errorEntries']!r}"

    window = {
        "assetId": asset_id, "propertyId": prop_id,
        "startTimeInSeconds": begin, "endTimeInSeconds": raw[-1][0],
        "quality": "GOOD", "intervalInSeconds": STEP_S, "type": "LINEAR_INTERPOLATION",
    }
    expected = list(range(begin, raw[-1][0] + 1, STEP_S))
    deadline = time.monotonic() + 90
    while True:
        whole = sw.get_interpolated_asset_property_values(**window)
        if _stamps(whole) == expected:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"interpolation gave {_stamps(whole)!r}, expected {expected!r}")
        time.sleep(2)

    head = sw.get_interpolated_asset_property_values(**window, maxResults=3)
    assert _stamps(head) == expected[:3], f"first page {_stamps(head)!r} != {expected[:3]!r}"
    token = head.get("nextToken")
    assert token, f"3 of {len(expected)} intervals came back with no nextToken: {head!r}"
    assert token != NEVER_ISSUED, "the service returned the never-issued token itself"

    code, message = _rejection(lambda: sw.get_interpolated_asset_property_values(
        **window, maxResults=3, nextToken=NEVER_ISSUED))
    # Only the text before any bracketed per-request detail is graded.
    refused = (code, message.split(" (", 1)[0])
    assert refused == ("InvalidRequestException", "Invalid next token provided"), (
        f"an unreturned nextToken was answered {code!r} with message {message!r}")

    after = sw.get_interpolated_asset_property_values(**window, maxResults=3, nextToken=token)
    assert _stamps(after) == expected[3:6], (
        f"the returned token resumed at {_stamps(after)!r}, expected {expected[3:6]!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
