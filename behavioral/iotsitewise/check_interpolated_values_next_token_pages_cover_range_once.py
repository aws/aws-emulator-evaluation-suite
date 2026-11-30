"""interpolated-values-next-token-pages-cover-range-once."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "interpolated-values-next-token-pages-cover-range-once"
GROUP = "pagination"
SERVICES = ["iotsitewise"]

_STEP_S = 10
_SPAN_S = 80
_PAGE = 3


def _settle(read, done, budget_s: float, what: str):
    """Re-read until ``done(value)`` holds; fail naming ``what`` and the last value."""
    deadline = time.monotonic() + budget_s
    value = read()
    while not done(value):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s}s; last read {value!r}")
        time.sleep(2)
        value = read()
    return value


def _gone(read, budget_s: float, what: str) -> None:
    """Poll ``read`` until it raises ResourceNotFoundException."""
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"{what} still readable {budget_s}s after its delete")


def _settled_then_delete_model(sw, model_id: str) -> None:
    """DeleteAssetModel needs ACTIVE or FAILED, so wait out any propagation first."""
    _settle(lambda: sw.describe_asset_model(assetModelId=model_id)["assetModelStatus"]["state"],
            lambda s: s in ("ACTIVE", "FAILED"), 20, "model settled before delete")
    sw.delete_asset_model(assetModelId=model_id)


def _delete(call, read, what: str) -> None:
    try:
        call()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    _gone(read, 25, what)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetInterpolatedAssetPropertyValues pages a range through nextToken: every interval appears on
    exactly one page, values follow the line between readings, and only the last page has no token.
    """
    sw = ctx.client("iotsitewise")

    model = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-interp-model-"),
        assetModelProperties=[{"name": "Flow", "dataType": "DOUBLE", "type": {"measurement": {}}}],
        tags={"sim2real": CHECK},
    )
    model_id = model["assetModelId"]
    ctx.on_cleanup(lambda mid=model_id: _delete(
        lambda: _settled_then_delete_model(sw, mid),
        lambda: sw.describe_asset_model(assetModelId=mid), "asset model"))
    described = _settle(lambda: sw.describe_asset_model(assetModelId=model_id),
                        lambda d: d["assetModelStatus"]["state"] in ("ACTIVE", "FAILED"), 180,
                        "model ACTIVE")
    assert described["assetModelStatus"]["state"] == "ACTIVE", (
        f"asset model settled in {described['assetModelStatus']!r}"
    )
    prop_id = described["assetModelProperties"][0]["id"]

    asset = sw.create_asset(assetName=ctx.unique_name("sim2real-interp-asset-"),
                            assetModelId=model_id, tags={"sim2real": CHECK})
    asset_id = asset["assetId"]
    ctx.on_cleanup(lambda aid=asset_id: _delete(
        lambda: sw.delete_asset(assetId=aid),
        lambda: sw.describe_asset(assetId=aid), "asset"))
    state = _settle(lambda: sw.describe_asset(assetId=asset_id)["assetStatus"]["state"],
                    lambda s: s in ("ACTIVE", "FAILED"), 180, "asset ACTIVE")
    assert state == "ACTIVE", f"asset settled in {state!r}"

    # Two readings on the line value == seconds since t0, so each interval's expected value is known.
    t0 = int(time.time()) - 900
    put = sw.batch_put_asset_property_value(entries=[{
        "entryId": "flow",
        "assetId": asset_id,
        "propertyId": prop_id,
        "propertyValues": [
            {"value": {"doubleValue": 0.0}, "timestamp": {"timeInSeconds": t0}, "quality": "GOOD"},
            {"value": {"doubleValue": float(_SPAN_S)},
             "timestamp": {"timeInSeconds": t0 + _SPAN_S}, "quality": "GOOD"},
        ],
    }])
    assert put["errorEntries"] == [], f"ingest refused entries: {put['errorEntries']!r}"

    query = {
        "assetId": asset_id, "propertyId": prop_id,
        "startTimeInSeconds": t0, "endTimeInSeconds": t0 + _SPAN_S,
        "quality": "GOOD", "intervalInSeconds": _STEP_S, "type": "LINEAR_INTERPOLATION",
        "maxResults": _PAGE,
    }

    def _walk():
        pages, token = [], None
        while len(pages) < 20:
            kwargs = dict(query, nextToken=token) if token else query
            out = sw.get_interpolated_asset_property_values(**kwargs)
            pages.append(out)
            token = out.get("nextToken")
            if not token:
                return pages
        raise AssertionError(f"pagination did not end after {len(pages)} pages")

    # The interval grid includes both ends of the range.
    expected = {t0 + k * _STEP_S for k in range(0, _SPAN_S // _STEP_S + 1)}

    def _stamps(pages):
        return [v["timestamp"]["timeInSeconds"] for p in pages
                for v in p["interpolatedAssetPropertyValues"]]

    pages = _settle(_walk, lambda ps: set(_stamps(ps)) >= expected, 240,
                    "interpolated values for every interval")

    stamps = _stamps(pages)
    assert len(stamps) == len(set(stamps)), f"an interval was returned on two pages: {stamps!r}"
    assert set(stamps) == expected, (
        f"pages covered {sorted(s - t0 for s in stamps)!r} seconds past t0, "
        f"expected {sorted(s - t0 for s in expected)!r}"
    )
    sizes = [len(p["interpolatedAssetPropertyValues"]) for p in pages]
    assert all(n <= _PAGE for n in sizes), f"a page exceeded maxResults={_PAGE}: sizes {sizes!r}"
    assert len(pages) >= -(-len(expected) // _PAGE), f"too few pages for the range: sizes {sizes!r}"
    assert all("nextToken" in p for p in pages[:-1]) and "nextToken" not in pages[-1], (
        f"token presence per page was {['nextToken' in p for p in pages]!r}"
    )
    for p in pages:
        for v in p["interpolatedAssetPropertyValues"]:
            got = v["value"]["doubleValue"]
            want = float(v["timestamp"]["timeInSeconds"] - t0)
            assert abs(got - want) < 1e-6, f"interval at t0+{want:.0f}s interpolated to {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
