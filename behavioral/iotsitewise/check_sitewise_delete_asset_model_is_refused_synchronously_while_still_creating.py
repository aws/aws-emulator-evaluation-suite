"""sitewise-delete-asset-model-is-refused-synchronously-while-still-creating."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sitewise-delete-asset-model-is-refused-synchronously-while-still-creating"
_TAGS = {"sim2real": CHECK}
GROUP = "asset-model-delete-rejection"
SERVICES = ["iotsitewise"]

_SETTLE_DEADLINE_S = 180.0
_MEASUREMENT = {"name": "ActivePower", "dataType": "DOUBLE", "type": {"measurement": {}}}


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


def _error(fn):
    """Call fn(); return the ClientError's (code, message). An unexpected SUCCESS raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a ClientError, call succeeded with {result!r}")


def _best_effort_delete(sw, model_id: str) -> None:
    """Delete the model, retrying while it is still settling from CREATING — the one condition
    this check's own early assertions can leave it in."""
    deadline = time.monotonic() + _SETTLE_DEADLINE_S
    while True:
        try:
            sw.delete_asset_model(assetModelId=model_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code == "InvalidRequestException" and time.monotonic() < deadline:
                time.sleep(3.0)
                continue
            raise


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteAssetModel on a model still mid-CREATING is refused synchronously with
    InvalidRequestException naming the model's own unsettled state; the model is untouched and the
    identical delete succeeds once the model settles ACTIVE."""
    sw = ctx.client("iotsitewise")
    model_name = ctx.unique_name("sim2real-scn-sw-creating-")
    created = sw.create_asset_model(
        tags=_TAGS,
        assetModelName=model_name,
        assetModelProperties=[_MEASUREMENT],
    )
    model_id = created["assetModelId"]
    ctx.on_cleanup(lambda: _best_effort_delete(sw, model_id))

    # The create answer pins CREATING; the delete follows it with no read in between, inside the
    # window the model takes to settle.
    pre_state = created["assetModelStatus"]["state"]
    assert pre_state == "CREATING", f"CreateAssetModel answered state {pre_state!r}, expected CREATING"

    code, message = _error(lambda: sw.delete_asset_model(assetModelId=model_id))
    assert code == "InvalidRequestException", (
        f"deleting a model that is still CREATING raised {code!r}; real AWS refuses it with "
        f"InvalidRequestException because a model may only be modified once it leaves CREATING — "
        f"the opposite blocker from the identical-looking refusal an existing asset causes once ACTIVE"
    )
    expected_message = (
        f"This asset model must be ACTIVE or FAILED before you can modify it. "
        f"AssetModelID: {model_id} AssetModelName: {model_name} AssetModelState: CREATING"
    )
    assert message == expected_message, f"expected message {expected_message!r}, got {message!r}"

    mid_state = sw.describe_asset_model(assetModelId=model_id)["assetModelStatus"]["state"]
    assert mid_state != "DELETING", (
        f"the model moved to DELETING after a delete real AWS refused outright; a refusal while "
        f"CREATING must leave the model's own in-flight transition untouched"
    )

    settled = _settle(sw, model_id)
    assert settled["state"] == "ACTIVE", f"the model settled at {settled!r}, expected ACTIVE"

    # Positive control: the identical delete, issued once the model is no longer busy, succeeds.
    accepted = sw.delete_asset_model(assetModelId=model_id)
    assert accepted["assetModelStatus"]["state"] == "DELETING", (
        f"the same delete, issued once the model settled ACTIVE, answered "
        f"{accepted['assetModelStatus']['state']!r} instead of DELETING — the control did not pass, "
        f"so the refusal above proves nothing"
    )
    deadline = time.monotonic() + _SETTLE_DEADLINE_S
    gone_code = None
    while time.monotonic() < deadline:
        try:
            sw.describe_asset_model(assetModelId=model_id)
        except ClientError as exc:
            gone_code = exc.response["Error"]["Code"]
            break
        time.sleep(3.0)
    assert gone_code == "ResourceNotFoundException", (
        f"the asset model {model_id!r} did not delete within {_SETTLE_DEADLINE_S}s "
        f"(last describe error code={gone_code!r})"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
