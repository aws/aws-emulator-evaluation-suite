"""sitewise-create-asset-model-rejects-a-duplicate-property-name."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sitewise-create-asset-model-rejects-a-duplicate-property-name"
#: Every asset model and asset this check creates carries this tag.
_TAGS = {"sim2real": CHECK}
GROUP = "asset-model-property-uniqueness-rejection"
SERVICES = ["iotsitewise"]

#: Every asset-model transition measured in this account settled in 6.2 s. 180 s is the tail
#: allowance, and it is deliberately BELOW 300 so this suite does not lift its own wrapper to 1800 s.
_SETTLE_DEADLINE_S = 180.0

_MEASUREMENT = {"name": "ActivePower", "dataType": "DOUBLE", "type": {"measurement": {}}}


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
                    if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                        raise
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

    The account is shared, so page one is not the answer: another run's models can push this one's
    off it and the membership assertion would then fail for a reason unrelated to fidelity.
    """
    names: list[str] = []
    for page in sw.get_paginator("list_asset_models").paginate():
        names.extend(s["name"] for s in page["assetModelSummaries"])
    return names


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Two properties with the same name in one CreateAssetModel are rejected synchronously with
    InvalidRequestException naming the property, and no model is created: property names are the
    handles a model's own properties are resolved by, and a duplicate would make that ambiguous.
    """
    sw = ctx.client("iotsitewise")
    models: list[str] = []
    ctx.on_cleanup(_reaper(sw, models))  # BEFORE the first create

    code, message = _error_and_message(lambda: sw.create_asset_model(
        tags=_TAGS,
        assetModelName=ctx.unique_name("sim2real-scn-sw-dupprop-"),
        assetModelProperties=[_MEASUREMENT, dict(_MEASUREMENT)],
    ))
    assert (code, message) == (
        "InvalidRequestException",
        f"Property {_MEASUREMENT['name']} name is not unique in the Asset Model.",
    ), (
        "the refusal must be InvalidRequestException naming the duplicated property, got "
        f"{code!r}: {message!r}"
    )
    assert not [n for n in _model_names(sw) if n.startswith("sim2real-scn-sw-dupprop-")], (
        "the refused create left an asset model behind — the effect is not absent"
    )

    good = sw.create_asset_model(
        tags=_TAGS,
        assetModelName=ctx.unique_name("sim2real-scn-sw-uniqprop-"),
        assetModelProperties=[
            _MEASUREMENT,
            {"name": "TotalActivePower", "dataType": "DOUBLE", "type": {"measurement": {}}},
        ],
    )["assetModelId"]
    models.append(good)
    assert _settle(sw, good)["state"] == "ACTIVE", (
        "the control model with two distinctly named measurements did not reach ACTIVE"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
