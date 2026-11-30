"""sitewise-create-asset-model-rejects-a-property-name-in-propertyid-with-a-hierarchyid."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sitewise-create-asset-model-rejects-a-property-name-in-propertyid-with-a-hierarchyid"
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
    deletes newest-first and retries whatever is still live once per pass, raising if any model
    outlives every pass.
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
                    live.append(model_id)
                    continue
                live.append(model_id)
                try:
                    sw.delete_asset_model(assetModelId=model_id)
                except ClientError:
                    pass
            if not live:
                return
            time.sleep(5.0)
        raise AssertionError(f"asset model(s) survived teardown: {live!r}")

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
    """The AWS error (code, message) fn() raises: the code pins the class, the message WHICH rule fired.

    Raises when the call SUCCEEDS rather than returning a falsy sentinel.
    """
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error message")


def _model_names(sw) -> list[str]:
    """Every asset-model name in the account, paginated.

    The account is shared with concurrent runs, so page one is not the answer: another run's
    models can push this one off it, and the membership assertion would then fail for a reason
    unrelated to fidelity.
    """
    names: list[str] = []
    for page in sw.get_paginator("list_asset_models").paginate():
        names.extend(s["name"] for s in page["assetModelSummaries"])
    return names


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A property NAME in a metric variable's `propertyId` resolves to that property's uuid for a
    same-model reference, but is refused with InvalidRequestException once `hierarchyId` is also
    present on that variable — even though `hierarchyId` itself accepts a name either way.
    """
    sw = ctx.client("iotsitewise")
    models: list[str] = []
    ctx.on_cleanup(_reaper(sw, models))  # BEFORE the first create

    # Positive control, half one: a property NAME in propertyId, same model, no hierarchyId.
    child = sw.create_asset_model(
        tags=_TAGS,
        assetModelName=ctx.unique_name("sim2real-scn-sw-child-"),
        assetModelProperties=[
            _MEASUREMENT,
            _metric("ActivePowerAvg", [{"name": "power", "value": {"propertyId": "ActivePower"}}]),
        ],
    )["assetModelId"]
    models.append(child)
    assert _settle(sw, child)["state"] == "ACTIVE", "the same-model name reference did not settle ACTIVE"

    described = sw.describe_asset_model(assetModelId=child)
    by_name = {p["name"]: p["id"] for p in described["assetModelProperties"]}
    resolved = next(
        p for p in described["assetModelProperties"] if p["name"] == "ActivePowerAvg"
    )
    variable = resolved["type"]["metric"]["variables"][0]["value"]
    assert variable["propertyId"] == by_name["ActivePower"], (
        f"the same-model propertyId came back as {variable['propertyId']!r}; real AWS resolves the "
        f"property NAME 'ActivePower' into that property's uuid {by_name['ActivePower']!r}"
    )
    assert "hierarchyId" not in variable, (
        f"a same-model variable came back carrying a hierarchyId: {variable!r}"
    )

    # Break exactly one thing: keep the NAME in propertyId and add hierarchyId.
    code, message = _error_and_message(lambda: sw.create_asset_model(
        tags=_TAGS,
        assetModelName=ctx.unique_name("sim2real-scn-sw-byname-"),
        assetModelProperties=[
            _metric(
                "FleetAverageActivePower",
                [{"name": "power", "value": {"propertyId": "ActivePowerAvg", "hierarchyId": "Turbines"}}],
            )
        ],
        assetModelHierarchies=[{"name": "Turbines", "childAssetModelId": child}],
    ))
    assert code == "InvalidRequestException", (
        f"a property NAME in propertyId alongside a hierarchyId raised {code!r}; real AWS rejects it "
        f"with InvalidRequestException: {message!r}"
    )
    assert message == "Property Id ActivePowerAvg invalid for variables in Metric property.", (
        f"a property NAME in propertyId alongside a hierarchyId was rejected with {message!r}; real "
        f"AWS calls the NAME an invalid property id rather than resolving or a missing-property error"
    )
    assert not [n for n in _model_names(sw) if n.startswith("sim2real-scn-sw-byname-")], (
        "the refused create left an asset model behind — the effect is not absent"
    )

    # Positive control, half two: the same request with hierarchyId still a NAME but propertyId an id.
    parent = sw.create_asset_model(
        tags=_TAGS,
        assetModelName=ctx.unique_name("sim2real-scn-sw-parent-"),
        assetModelProperties=[
            _metric(
                "FleetAverageActivePower",
                [{"name": "power", "value": {"propertyId": by_name["ActivePowerAvg"], "hierarchyId": "Turbines"}}],
            )
        ],
        assetModelHierarchies=[{"name": "Turbines", "childAssetModelId": child}],
    )["assetModelId"]
    models.append(parent)
    assert _settle(sw, parent)["state"] == "ACTIVE", (
        "the control parent — hierarchyId by NAME, propertyId by id — did not reach ACTIVE"
    )
    pd = sw.describe_asset_model(assetModelId=parent)
    hierarchy_id = pd["assetModelHierarchies"][0]["id"]
    parent_var = pd["assetModelProperties"][0]["type"]["metric"]["variables"][0]["value"]
    assert parent_var["hierarchyId"] == hierarchy_id, (
        f"the hierarchy NAME 'Turbines' resolved to {parent_var['hierarchyId']!r}, not to the "
        f"hierarchy's own id {hierarchy_id!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
