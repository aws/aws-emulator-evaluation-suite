"""sitewise-create-asset-model-settles-failed-when-a-metric-reaches-outside-its-hierarchy."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sitewise-create-asset-model-settles-failed-when-a-metric-reaches-outside-its-hierarchy"
#: Every asset model and asset this check creates carries this tag.
_TAGS = {"sim2real": CHECK}
GROUP = "asset-model-async-validation-rejection"
SERVICES = ["iotsitewise"]

#: Every asset-model transition measured in this account settled in 6.2 s. 180 s is the tail
#: allowance, and it is deliberately BELOW 300 so this suite does not lift its own wrapper to 1800 s.
_SETTLE_DEADLINE_S = 180.0

_MEASUREMENT = {"name": "ActivePower", "dataType": "DOUBLE", "type": {"measurement": {}}}


def _metric(name: str, variables: list[dict], expression: str = "avg(power)",
            interval: str = "5m") -> dict:
    return {
        "name": name,
        "dataType": "DOUBLE",
        "type": {
            "metric": {
                "expression": expression,
                "variables": variables,
                "window": {"tumbling": {"interval": interval}},
            }
        },
    }


def _reaper(sw, ids: list[str]):
    """Issue every delete newest-first, THEN wait once: deletion is async and reverse-dependency
    ordered, so a per-model wait-then-delete would serialise and make teardown's clock their sum."""

    def _reap() -> None:
        live: list[str] = []
        for _ in range(12):
            live = []
            for model_id in reversed(ids):
                try:
                    sw.describe_asset_model(assetModelId=model_id)
                except ClientError as exc:
                    if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                        continue
                    live.append(model_id)
                    continue
                live.append(model_id)
                try:
                    sw.delete_asset_model(assetModelId=model_id)
                except ClientError as exc:
                    if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                        continue
                    raise
            if not live:
                return
            time.sleep(5.0)
        raise AssertionError(f"iotsitewise asset models survived teardown: {live!r}")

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


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A metric variable whose `hierarchyId` names a declared hierarchy but whose `propertyId`
    belongs to a model outside it is accepted with 200/`CREATING`, then settles at FAILED with
    `error.code = VALIDATION_ERROR`; the same variable aimed at the real child reaches ACTIVE."""
    sw = ctx.client("iotsitewise")
    models: list[str] = []
    ctx.on_cleanup(_reaper(sw, models))  # BEFORE the first create

    def _child() -> str:
        model_id = sw.create_asset_model(
            tags=_TAGS,
            assetModelName=ctx.unique_name("sim2real-scn-sw-child-"),
            assetModelProperties=[
                _MEASUREMENT,
                _metric("ActivePowerAvg",
                        [{"name": "power", "value": {"propertyId": "ActivePower"}}]),
            ],
        )["assetModelId"]
        models.append(model_id)
        assert _settle(sw, model_id)["state"] == "ACTIVE", "a child model did not reach ACTIVE"
        return model_id

    in_hierarchy = _child()
    stranger = _child()
    stranger_metric = {
        p["name"]: p["id"]
        for p in sw.describe_asset_model(assetModelId=stranger)["assetModelProperties"]
    }["ActivePowerAvg"]

    # Break exactly one thing: the hierarchy names in_hierarchy, the variable names stranger's metric.
    bad = sw.create_asset_model(
        tags=_TAGS,
        assetModelName=ctx.unique_name("sim2real-scn-sw-stranger-"),
        assetModelProperties=[
            _metric("FleetAverageActivePower",
                    [{"name": "power",
                      "value": {"propertyId": stranger_metric, "hierarchyId": "Turbines"}}])],
        assetModelHierarchies=[{"name": "Turbines", "childAssetModelId": in_hierarchy}],
    )
    models.append(bad["assetModelId"])
    assert bad["assetModelStatus"]["state"] == "CREATING", (
        f"the out-of-hierarchy reference was answered with "
        f"{bad['assetModelStatus']['state']!r}; real AWS accepts it as CREATING"
    )
    status = _settle(sw, bad["assetModelId"])
    assert status["state"] == "FAILED", (
        f"a metric reaching outside its hierarchy settled at {status['state']!r}; real AWS settles it "
        f"at FAILED"
    )
    assert status["error"]["code"] == "VALIDATION_ERROR", (
        f"the failed model reports {status['error']['code']!r}, real AWS reports VALIDATION_ERROR"
    )
    assert status["error"]["message"] == (
        "A formula property references a child asset model property that doesn't exist."
    ), (
        f"the failure message is {status['error']['message']!r}; real AWS reports the child-property "
        f"resolution failure, not the non-metric rule its sibling check grades"
    )

    # Positive control: the same shape aimed at the hierarchy's real child.
    in_metric = {
        p["name"]: p["id"]
        for p in sw.describe_asset_model(assetModelId=in_hierarchy)["assetModelProperties"]
    }["ActivePowerAvg"]
    good = sw.create_asset_model(
        tags=_TAGS,
        assetModelName=ctx.unique_name("sim2real-scn-sw-inhier-"),
        assetModelProperties=[
            _metric("FleetAverageActivePower",
                    [{"name": "power",
                      "value": {"propertyId": in_metric, "hierarchyId": "Turbines"}}])],
        assetModelHierarchies=[{"name": "Turbines", "childAssetModelId": in_hierarchy}],
    )["assetModelId"]
    models.append(good)
    assert _settle(sw, good)["state"] == "ACTIVE", (
        "the control, aimed at the hierarchy's own child, did not reach ACTIVE"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
