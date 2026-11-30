"""sitewise-create-asset-model-rejects-a-cross-model-property-reference-with-no-hierarchyid."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sitewise-create-asset-model-rejects-a-cross-model-property-reference-with-no-hierarchyid"
#: Every asset model and asset this check creates carries this tag.
_TAGS = {"sim2real": CHECK}
GROUP = "asset-model-reference-resolution-rejection"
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
    deletes newest-first and waits once, raising if any model is still live when its budget runs out.
    """

    def _reap() -> None:
        live: list[str] = []
        detail = ""
        for _ in range(12):
            live = []
            for model_id in reversed(ids):
                try:
                    sw.describe_asset_model(assetModelId=model_id)
                except ClientError as exc:
                    if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                        continue
                    live.append(model_id)
                    detail = str(exc)
                    continue
                live.append(model_id)
                try:
                    sw.delete_asset_model(assetModelId=model_id)
                except ClientError as exc:
                    if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                        detail = str(exc)
            if not live:
                return
            time.sleep(5.0)
        raise AssertionError(
            f"iotsitewise asset model(s) survived teardown: {live!r} ({detail})"
        )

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


def _error_and_message(fn) -> tuple[str, str]:
    """The AWS error (code, message) fn() raises: the code pins the class, the message WHICH rule fired."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error message")


def _model_names(sw) -> list[str]:
    """Every asset-model name in the account, paginated.

    The account can already hold many asset models, so page one alone cannot prove this name is
    absent.
    """
    names: list[str] = []
    for page in sw.get_paginator("list_asset_models").paginate():
        names.extend(s["name"] for s in page["assetModelSummaries"])
    return names


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A metric variable naming another model's property id with NO `hierarchyId` is rejected
    SYNCHRONOUSLY with InvalidRequestException `Property <uuid> does not exist.`, even though the
    id is real but unresolvable without a scope; adding the `hierarchyId` that selects it is accepted.
    """
    sw = ctx.client("iotsitewise")
    models: list[str] = []
    ctx.on_cleanup(_reaper(sw, models))  # BEFORE the first create

    child = sw.create_asset_model(
        tags=_TAGS,
        assetModelName=ctx.unique_name("sim2real-scn-sw-child-"),
        assetModelProperties=[
            _MEASUREMENT,
            _metric("ActivePowerAvg", [{"name": "power", "value": {"propertyId": "ActivePower"}}]),
        ],
    )["assetModelId"]
    models.append(child)
    assert _settle(sw, child)["state"] == "ACTIVE", "the child model did not reach ACTIVE"
    child_metric_id = {
        p["name"]: p["id"]
        for p in sw.describe_asset_model(assetModelId=child)["assetModelProperties"]
    }["ActivePowerAvg"]

    # Break exactly one thing: drop hierarchyId from an otherwise resolvable reference.
    code, message = _error_and_message(lambda: sw.create_asset_model(
        tags=_TAGS,
        assetModelName=ctx.unique_name("sim2real-scn-sw-nohier-"),
        assetModelProperties=[
            _metric("FleetAverageActivePower",
                    [{"name": "power", "value": {"propertyId": child_metric_id}}])],
        assetModelHierarchies=[{"name": "Turbines", "childAssetModelId": child}],
    ))
    assert code == "InvalidRequestException", (
        f"the refusal must be the request-validation error InvalidRequestException, got {code!r}: "
        f"{message!r}"
    )
    assert message == f"Property {child_metric_id} does not exist.", (
        f"a cross-model reference with no hierarchyId was rejected with {message!r}; real AWS says "
        f"the property does not exist, naming the very id that demonstrably does exist on the child"
    )
    assert not [n for n in _model_names(sw) if n.startswith("sim2real-scn-sw-nohier-")], (
        "the refused create left an asset model behind — the effect is not absent"
    )

    # Positive control: add back the one key that selects the scope.
    parent = sw.create_asset_model(
        tags=_TAGS,
        assetModelName=ctx.unique_name("sim2real-scn-sw-withhier-"),
        assetModelProperties=[
            _metric("FleetAverageActivePower",
                    [{"name": "power",
                      "value": {"propertyId": child_metric_id, "hierarchyId": "Turbines"}}])],
        assetModelHierarchies=[{"name": "Turbines", "childAssetModelId": child}],
    )["assetModelId"]
    models.append(parent)
    assert _settle(sw, parent)["state"] == "ACTIVE", (
        "the control — the same propertyId WITH a hierarchyId — did not reach ACTIVE"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
