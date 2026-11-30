"""sitewise-a-failed-asset-model-is-still-listed-and-still-describable."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sitewise-a-failed-asset-model-is-still-listed-and-still-describable"
#: Every asset model and asset this check creates carries this tag.
_TAGS = {"sim2real": CHECK}
GROUP = "environment-fidelity"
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
    """A single net over every model this check creates: issue every delete, THEN wait once.

    Asset-model deletion is asynchronous AND reverse-dependency ordered, so a per-create net would
    serialise a delete-and-wait per model and make teardown's clock the sum. This issues all the
    deletes newest-first and waits once, raising if any model is still live when the net runs out.
    """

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
                    raise
                live.append(model_id)
                try:
                    sw.delete_asset_model(assetModelId=model_id)
                except ClientError as exc:
                    if exc.response["Error"]["Code"] not in (
                        "ResourceNotFoundException", "ConflictingOperationException"
                    ):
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


def _summaries(sw) -> list[dict]:
    """Every asset-model summary in the account, paginated.

    The account is shared, so page one is not the answer: another run's models can push this
    one's off it and a membership assertion would then fail for a reason unrelated to fidelity.
    """
    out: list[dict] = []
    for page in sw.get_paginator("list_asset_models").paginate():
        out.extend(page["assetModelSummaries"])
    return out


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A model that settled at FAILED remains in ListAssetModels with `status.state = FAILED`
    and remains fully describable — properties, hierarchies, version and eTag all present — so a
    rollup that never armed is findable rather than silently absent.
    """
    sw = ctx.client("iotsitewise")
    models: list[str] = []
    ctx.on_cleanup(_reaper(sw, models))  # BEFORE the first create

    child = sw.create_asset_model(
        tags=_TAGS,
        assetModelName=ctx.unique_name("sim2real-scn-sw-child-"),
        assetModelProperties=[_MEASUREMENT],
    )["assetModelId"]
    models.append(child)
    assert _settle(sw, child)["state"] == "ACTIVE", "the child model did not reach ACTIVE"
    measurement_id = sw.describe_asset_model(
        assetModelId=child)["assetModelProperties"][0]["id"]

    failed_name = ctx.unique_name("sim2real-scn-sw-observable-")
    failed_id = sw.create_asset_model(
        tags=_TAGS,
        assetModelName=failed_name,
        assetModelProperties=[
            _metric("FleetAverageActivePower",
                    [{"name": "power",
                      "value": {"propertyId": measurement_id, "hierarchyId": "Turbines"}}])],
        assetModelHierarchies=[{"name": "Turbines", "childAssetModelId": child}],
    )["assetModelId"]
    models.append(failed_id)
    status = _settle(sw, failed_id)
    assert status["state"] == "FAILED", (
        f"the deliberately illegal model settled at {status['state']!r}; this check needs a FAILED "
        f"model to observe"
    )

    listed = [s for s in _summaries(sw) if s["id"] == failed_id]
    assert len(listed) == 1, (
        f"ListAssetModels reports {len(listed)} entries for the FAILED model {failed_id!r}; real AWS "
        f"keeps it listed"
    )
    assert listed[0]["status"]["state"] == "FAILED", (
        f"the summary for the failed model reports {listed[0]['status']['state']!r}"
    )
    assert listed[0]["name"] == failed_name, (
        f"the summary names the failed model {listed[0]['name']!r}, created as {failed_name!r}"
    )

    described = sw.describe_asset_model(assetModelId=failed_id)
    assert [p["name"] for p in described["assetModelProperties"]] == [
        "FleetAverageActivePower"], (
        f"the failed model describes properties {[p['name'] for p in described['assetModelProperties']]!r}"
    )
    assert [h["name"] for h in described["assetModelHierarchies"]] == ["Turbines"], (
        f"the failed model describes hierarchies "
        f"{[h['name'] for h in described['assetModelHierarchies']]!r}"
    )
    assert described["eTag"], "the failed model reports no eTag"
    assert described["assetModelVersion"], "the failed model reports no assetModelVersion"
    assert described["assetModelStatus"]["error"]["code"] == "VALIDATION_ERROR", (
        f"the described failed model reports "
        f"{described['assetModelStatus']['error']['code']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
