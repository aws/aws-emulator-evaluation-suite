"""sitewise-an-asset-inherits-its-property-ids-from-its-asset-model."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sitewise-an-asset-inherits-its-property-ids-from-its-asset-model"
#: Every asset model and asset this check creates carries this tag.
_TAGS = {"sim2real": CHECK}
GROUP = "asset-model-to-asset-propagation"
SERVICES = ["iotsitewise"]

#: Every asset-model transition measured in this account settled in 6.2 s. 180 s is the tail
#: allowance, and it is deliberately BELOW 300 so this suite does not lift its own wrapper to 1800 s.
_SETTLE_DEADLINE_S = 180.0

_MEASUREMENT = {"name": "ActivePower", "dataType": "DOUBLE", "type": {"measurement": {}}}


def _reaper(sw, ids: list[str]):
    """A single net over every model this check creates: issue every delete, THEN wait once.

    Asset-model deletion is asynchronous AND reverse-dependency ordered, so a per-create net would
    serialise a delete-and-wait per model and make teardown's clock the sum. This issues each
    delete once and waits once, raising if a model is still live when the budget runs out.
    """

    def _reap() -> None:
        attempted: set[str] = set()
        live: list[str] = []
        for _ in range(12):
            live = []
            for model_id in reversed(ids):
                try:
                    sw.describe_asset_model(assetModelId=model_id)
                except ClientError as exc:
                    if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                        continue
                    raise
                live.append(model_id)
                if model_id not in attempted:
                    attempted.add(model_id)
                    try:
                        sw.delete_asset_model(assetModelId=model_id)
                    except ClientError as exc:
                        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                            raise
            if not live:
                return
            time.sleep(5.0)
        raise AssertionError(f"iotsitewise asset model(s) survived teardown: {live!r}")

    return _reap


def _settle(sw, model_id: str) -> dict:
    """Poll one asset model to a TERMINAL state and return its status."""
    deadline = time.monotonic() + _SETTLE_DEADLINE_S
    last = None
    while time.monotonic() < deadline:
        last = sw.describe_asset_model(assetModelId=model_id)["assetModelStatus"]
        if last["state"] in ("ACTIVE", "FAILED"):
            return last
        time.sleep(3.0)
    raise AssertionError(
        f"asset model {model_id!r} never left {last!r} within {_SETTLE_DEADLINE_S}s"
    )


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An asset inherits its model's property ids verbatim and gains a `notification` block per
    property whose MQTT topic embeds the model, asset and property ids, reporting DISABLED
    without being asked; writes address a property by the model's id, so this is what makes them land.
    """
    sw = ctx.client("iotsitewise")
    models: list[str] = []
    assets: list[str] = []

    def _reap_assets() -> None:
        """Assets go before their model; registered second so LIFO pops it FIRST."""
        for asset_id in reversed(assets):
            try:
                sw.delete_asset(assetId=asset_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        for _ in range(12):
            live = []
            for asset_id in assets:
                try:
                    sw.describe_asset(assetId=asset_id)
                    live.append(asset_id)
                except ClientError as exc:
                    if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                        raise
            if not live:
                return
            time.sleep(5.0)
        raise AssertionError(f"iotsitewise asset(s) survived teardown: {assets!r}")

    ctx.on_cleanup(_reaper(sw, models))  # pops LAST
    ctx.on_cleanup(_reap_assets)  # pops FIRST — reverse dependency order

    model_id = sw.create_asset_model(
        tags=_TAGS,
        assetModelName=ctx.unique_name("sim2real-scn-sw-inherit-"),
        assetModelProperties=[
            _MEASUREMENT,
            {"name": "TotalActivePower", "dataType": "DOUBLE", "type": {"measurement": {}}},
        ],
    )["assetModelId"]
    models.append(model_id)
    assert _settle(sw, model_id)["state"] == "ACTIVE", "the model did not reach ACTIVE"
    model_ids = {
        p["name"]: p["id"]
        for p in sw.describe_asset_model(assetModelId=model_id)["assetModelProperties"]
    }

    asset_name = ctx.unique_name("sim2real-scn-sw-instance-")
    asset_id = sw.create_asset(tags=_TAGS, assetName=asset_name, assetModelId=model_id)["assetId"]
    assets.append(asset_id)
    deadline = time.monotonic() + _SETTLE_DEADLINE_S
    asset_state = None
    while time.monotonic() < deadline:
        asset_state = sw.describe_asset(assetId=asset_id)["assetStatus"]["state"]
        if asset_state in ("ACTIVE", "FAILED"):
            break
        time.sleep(3.0)
    assert asset_state == "ACTIVE", f"the asset settled at {asset_state!r}, expected ACTIVE"

    described = sw.describe_asset(assetId=asset_id)
    assert described["assetModelId"] == model_id, (
        f"the asset reports assetModelId {described['assetModelId']!r}, created from {model_id!r}"
    )
    asset_ids = {p["name"]: p["id"] for p in described["assetProperties"]}
    assert asset_ids == model_ids, (
        f"the asset's property ids {asset_ids!r} differ from the model's {model_ids!r}; an asset "
        f"inherits them verbatim, and BatchPutAssetPropertyValue addresses the model's id"
    )
    for prop in described["assetProperties"]:
        topic = prop["notification"]["topic"]
        assert f"/asset-models/{model_id}/" in topic, (
            f"the notification topic for {prop['name']!r} does not name the model: {topic!r}"
        )
        assert f"/assets/{asset_id}/" in topic, (
            f"the notification topic for {prop['name']!r} does not name the asset: {topic!r}"
        )
        assert topic.endswith(f"/properties/{prop['id']}"), (
            f"the notification topic for {prop['name']!r} does not end at the property id: {topic!r}"
        )
        assert prop["notification"]["state"] == "DISABLED", (
            f"the notification state for {prop['name']!r} is "
            f"{prop['notification']['state']!r}; real AWS derives DISABLED for an asset created "
            f"without one"
        )
        assert [step["name"] for step in prop["path"]] == [asset_name, prop["name"]], (
            f"the asset-side path for {prop['name']!r} is "
            f"{[s['name'] for s in prop['path']]!r}; real AWS names the ASSET, not the model"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
