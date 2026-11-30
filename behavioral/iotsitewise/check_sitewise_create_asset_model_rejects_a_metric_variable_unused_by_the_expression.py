"""sitewise-create-asset-model-rejects-a-metric-variable-unused-by-the-expression."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sitewise-create-asset-model-rejects-a-metric-variable-unused-by-the-expression"
#: Every asset model and asset this check creates carries this tag, so a leftover is attributable to it.
_TAGS = {"sim2real": CHECK}
GROUP = "asset-model-metric-expression-rejection"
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
    """Delete every asset model this check created, newest-first, and raise if one survives.

    Asset-model deletion is asynchronous and reverse-dependency ordered, so a per-create net would
    serialise a delete-and-wait per model and make teardown's clock the sum. This issues a delete
    for every surviving model each pass and polls them together instead.
    """

    def _reap() -> None:
        live = list(reversed(ids))
        for _ in range(12):
            still_live = []
            for model_id in live:
                try:
                    sw.describe_asset_model(assetModelId=model_id)
                except ClientError as exc:
                    if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                        continue
                    raise
                still_live.append(model_id)
                try:
                    sw.delete_asset_model(assetModelId=model_id)
                except ClientError as exc:
                    if exc.response["Error"]["Code"] not in (
                        "ResourceNotFoundException", "ConflictingOperationException",
                    ):
                        raise
            live = still_live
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
    """The AWS error (code, message) fn() raises: the code pins the class, the message WHICH rule fired."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error message")


def _model_names(sw) -> list[str]:
    """Every asset-model name in the account, paginated.

    The account may hold other concurrent activity, so page one is not the answer: another caller's
    models can push this one's off it and the membership assertion would then fail for a reason
    unrelated to fidelity.
    """
    names: list[str] = []
    for page in sw.get_paginator("list_asset_models").paginate():
        names.extend(s["name"] for s in page["assetModelSummaries"])
    return names


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A metric that declares a variable its expression never mentions is rejected synchronously
    with InvalidRequestException — SiteWise requires formulas to use every declared variable —
    while the same model whose expression consumes the variable reaches ACTIVE.
    """
    sw = ctx.client("iotsitewise")
    models: list[str] = []
    ctx.on_cleanup(_reaper(sw, models))  # BEFORE the first create

    code, message = _error_and_message(lambda: sw.create_asset_model(
        tags=_TAGS,
        assetModelName=ctx.unique_name("sim2real-scn-sw-unused-"),
        assetModelProperties=[
            _MEASUREMENT,
            _metric("ActivePowerAvg", [{"name": "power", "value": {"propertyId": "ActivePower"}}],
                    expression="1 + 1"),
        ],
    ))
    expected = (
        "InvalidRequestException",
        "`1 + 1`: Variable [power] is unused in formula. Formulas must use all defined variables",
    )
    assert (code, message) == expected, (
        f"an unused metric variable must be rejected with {expected!r}, got {(code, message)!r}"
    )
    assert not [n for n in _model_names(sw) if n.startswith("sim2real-scn-sw-unused-")], (
        "the refused create left an asset model behind — the effect is not absent"
    )

    good = sw.create_asset_model(
        tags=_TAGS,
        assetModelName=ctx.unique_name("sim2real-scn-sw-used-"),
        assetModelProperties=[
            _MEASUREMENT,
            _metric("ActivePowerAvg", [{"name": "power", "value": {"propertyId": "ActivePower"}}]),
        ],
    )["assetModelId"]
    models.append(good)
    assert _settle(sw, good)["state"] == "ACTIVE", (
        "the control model, whose expression consumes its one variable, did not reach ACTIVE"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
