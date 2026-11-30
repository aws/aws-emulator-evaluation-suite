"""sitewise-asset-model-active-waiter-and-a-hand-rolled-poll-agree."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sitewise-asset-model-active-waiter-and-a-hand-rolled-poll-agree"
#: Every asset model and asset this check creates carries this tag, so cleanup can find it.
_TAGS = {"sim2real": CHECK}
GROUP = "asset-model-wait-mechanism"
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
    deletes newest-first and waits once.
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
                    if exc.response["Error"]["Code"] != "ConflictingOperationException":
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


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The `asset_model_active` waiter and a hand-rolled `describe_asset_model` poll agree on
    terminal state: once the waiter returns, an immediate describe already reports ACTIVE with the
    metric's property reference resolved to the measurement's id.
    """
    sw = ctx.client("iotsitewise")
    models: list[str] = []
    ctx.on_cleanup(_reaper(sw, models))  # BEFORE the first create

    assert "asset_model_active" in sw.waiter_names, (
        f"botocore exposes no asset_model_active waiter for iotsitewise; it exposes "
        f"{sw.waiter_names!r}"
    )

    created = sw.create_asset_model(
        tags=_TAGS,
        assetModelName=ctx.unique_name("sim2real-scn-sw-wait-"),
        assetModelProperties=[
            _MEASUREMENT,
            _metric("ActivePowerAvg", [{"name": "power", "value": {"propertyId": "ActivePower"}}]),
        ],
    )
    model_id = created["assetModelId"]
    models.append(model_id)
    assert created["assetModelStatus"]["state"] == "CREATING", (
        f"create answered {created['assetModelStatus']['state']!r}; the waiter has nothing to wait "
        f"for unless the model starts CREATING"
    )

    waiter = sw.get_waiter("asset_model_active")
    waiter.wait(assetModelId=model_id, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    # The waiter returned, so a describe taken NOW must already agree.
    described = sw.describe_asset_model(assetModelId=model_id)
    assert described["assetModelStatus"]["state"] == "ACTIVE", (
        f"the asset_model_active waiter returned while DescribeAssetModel still reports "
        f"{described['assetModelStatus']['state']!r}"
    )
    metric_prop = next(
        p for p in described["assetModelProperties"] if p["name"] == "ActivePowerAvg")
    variable = metric_prop["type"]["metric"]["variables"][0]["value"]
    measurement_id = next(
        p["id"] for p in described["assetModelProperties"] if p["name"] == "ActivePower")
    assert variable["propertyId"] == measurement_id, (
        f"the waiter returned before the reference was resolved: the metric variable still reads "
        f"{variable['propertyId']!r}, not the measurement's id {measurement_id!r}"
    )

    # And the hand-rolled poll agrees that the state is already terminal, in one round.
    assert _settle(sw, model_id)["state"] == "ACTIVE", (
        "a describe poll taken after the waiter returned disagrees with it"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
