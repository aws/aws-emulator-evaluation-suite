"""sitewise-update-asset-model-rejects-a-property-respecified-by-name-instead-of-id."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sitewise-update-asset-model-rejects-a-property-respecified-by-name-instead-of-id"
#: Every asset model and asset this check creates carries this tag.
_TAGS = {"sim2real": CHECK}
GROUP = "asset-model-update-rejection"
SERVICES = ["iotsitewise"]

#: Every asset-model transition measured in this account settled in 6.2 s. 180 s is the tail
#: allowance, and it is deliberately BELOW 300 so this suite does not lift its own wrapper to 1800 s.
_SETTLE_DEADLINE_S = 180.0

_MEASUREMENT = {"name": "ActivePower", "dataType": "DOUBLE", "type": {"measurement": {}}}


def _reaper(sw, ids: list[str]):
    """A single net over every model this check creates: issue every delete, THEN wait once.

    Asset-model deletion is asynchronous AND reverse-dependency ordered, so a per-create net would
    serialise a delete-and-wait per model and make teardown's clock the sum. This issues all the
    deletes newest-first and waits once; a model still live when the budget runs out raises.
    """

    def _reap() -> None:
        live: list[str] = []
        last_error: ClientError | None = None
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
                    if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                        last_error = exc
            if not live:
                return
            time.sleep(5.0)
        detail = f"; last delete error: {last_error.response['Error']!r}" if last_error else ""
        raise AssertionError(f"iotsitewise asset model(s) {live!r} survived teardown{detail}")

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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateAssetModel is a whole-model REPLACE: respecifying an existing property by name
    without its server-assigned `id` is rejected SYNCHRONOUSLY with InvalidRequestException
    naming the property and the id it would have destroyed; carrying the id through succeeds.
    """
    sw = ctx.client("iotsitewise")
    models: list[str] = []
    ctx.on_cleanup(_reaper(sw, models))  # BEFORE the first create

    name = ctx.unique_name("sim2real-scn-sw-upd-")
    model_id = sw.create_asset_model(
        tags=_TAGS,
        assetModelName=name, assetModelProperties=[_MEASUREMENT])["assetModelId"]
    models.append(model_id)
    assert _settle(sw, model_id)["state"] == "ACTIVE", "the model did not reach ACTIVE"
    original = sw.describe_asset_model(assetModelId=model_id)["assetModelProperties"]
    original_id = original[0]["id"]

    code, message = _error_and_message(lambda: sw.update_asset_model(
        assetModelId=model_id, assetModelName=name, assetModelProperties=[_MEASUREMENT]))
    assert code == "InvalidRequestException", (
        f"the refusal must be the request-validation error InvalidRequestException, got {code!r}: "
        f"{message!r}"
    )
    assert message == (
        f"Cannot create property ActivePower. Creation will result in replacement of property "
        f"{original_id}"
    ), (
        f"respecifying a property by name was rejected with {message!r}; real AWS names both the "
        f"property and the id the replacement would have destroyed"
    )
    after = sw.describe_asset_model(assetModelId=model_id)["assetModelProperties"]
    assert [p["id"] for p in after] == [original_id], (
        f"the refused update changed the property set: {[(p['name'], p['id']) for p in after]!r}"
    )

    # Positive control: the same update carrying the id through succeeds and preserves it.
    sw.update_asset_model(
        assetModelId=model_id, assetModelName=name,
        assetModelProperties=[{"id": original_id, "name": "ActivePower", "dataType": "DOUBLE",
                               "type": {"measurement": {}}}],
    )
    assert _settle(sw, model_id)["state"] == "ACTIVE", "the control update did not settle ACTIVE"
    kept = sw.describe_asset_model(assetModelId=model_id)["assetModelProperties"]
    assert [p["id"] for p in kept] == [original_id], (
        f"an update carrying the property id through changed it anyway: "
        f"{[(p['name'], p['id']) for p in kept]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
