"""update-asset-property-alias-held-by-another-asset-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-asset-property-alias-held-by-another-asset-rejected"
GROUP = "property-aliases"
SERVICES = ["iotsitewise"]


_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _uuid(value, what: str) -> str:
    """``value`` when it has the lowercase UUID form SiteWise gives its ids; otherwise a failure."""
    assert isinstance(value, str) and _UUID.fullmatch(value), (
        f"{what} does not have the UUID form: {type(value).__name__} of length "
        f"{len(value) if isinstance(value, str) else 0}"
    )
    return value


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """The (code, message) ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _stop_at(ctx, cap: float) -> float:
    left = ctx.time_left()
    left = 600.0 if left is None else left
    return time.monotonic() + max(5.0, min(cap, left - 30.0))


def _until_active(ctx, read, what: str) -> None:
    stop = _stop_at(ctx, 240.0)
    while True:
        state = read()["state"]
        if state == "ACTIVE":
            return
        if state == "FAILED":
            raise AssertionError(f"{what} settled FAILED")
        if time.monotonic() > stop:
            raise AssertionError(f"{what} still {state!r}, never ACTIVE")
        time.sleep(2)


def _until_gone(ctx, read, what: str) -> None:
    stop = _stop_at(ctx, 240.0)
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError(f"{what} was still readable after its delete")
        time.sleep(2)


def _alias(sw, asset_id: str, prop_id: str):
    prop = sw.describe_asset_property(assetId=asset_id, propertyId=prop_id)["assetProperty"]
    return prop.get("alias")


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """A property alias one asset's property holds is refused for another asset's property, which
    stays unaliased, until the holder lets the alias go; then the same update succeeds.

    Reference: https://docs.aws.amazon.com/iot-sitewise/latest/APIReference/API_UpdateAssetProperty.html
    """
    sw = ctx.client("iotsitewise")
    tag = {"sim2real": CHECK}

    model_id = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-behav-alias-model-"),
        assetModelProperties=[
            {"name": "Level", "dataType": "DOUBLE", "type": {"measurement": {}}},
        ],
        tags=tag,
    )["assetModelId"]
    _uuid(model_id, "the asset model id")

    def drop_model() -> None:
        sw.delete_asset_model(assetModelId=model_id)
        _until_gone(ctx, lambda: sw.describe_asset_model(assetModelId=model_id), "the asset model")

    ctx.on_cleanup(_teardown(drop_model, "ResourceNotFoundException"))
    _until_active(
        ctx,
        lambda: sw.describe_asset_model(assetModelId=model_id)["assetModelStatus"],
        "the asset model",
    )

    assets = {}
    for role in ("holder", "claimant"):
        asset_id = sw.create_asset(
            assetName=ctx.unique_name(f"sim2real-behav-alias-{role}-"),
            assetModelId=model_id,
            tags=tag,
        )["assetId"]

        def drop_asset(aid=asset_id) -> None:
            sw.delete_asset(assetId=aid)
            _until_gone(ctx, lambda: sw.describe_asset(assetId=aid), "an asset")

        ctx.on_cleanup(_teardown(drop_asset, "ResourceNotFoundException"))
        assets[role] = _uuid(asset_id, f"the {role} asset id")
    for asset_id in assets.values():
        _until_active(ctx, lambda a=asset_id: sw.describe_asset(assetId=a)["assetStatus"], "an asset")

    assert assets["holder"] != assets["claimant"], "both assets carry one id"
    level = {
        role: _uuid(
            next(p["id"] for p in sw.describe_asset(assetId=a)["assetProperties"]),
            f"the {role} asset's property id",
        )
        for role, a in assets.items()
    }
    # Each asset's property carries the id of the model property it comes from.
    model_level = _uuid(
        next(
            p["id"] for p in sw.describe_asset_model(assetModelId=model_id)["assetModelProperties"]
        ),
        "the model's property id",
    )
    assert level == {"holder": model_level, "claimant": model_level}, (
        "the assets' property ids differ from the model property id they come from"
    )
    alias = "/sim2real/" + ctx.unique_name("tank-").lower() + "/level"

    sw.update_asset_property(
        assetId=assets["holder"], propertyId=level["holder"], propertyAlias=alias
    )
    _until_active(ctx, lambda: sw.describe_asset(assetId=assets["holder"])["assetStatus"], "holder")
    held = _alias(sw, assets["holder"], level["holder"])
    assert held == alias, f"the holder's property carries alias {held!r}, expected {alias!r}"

    got = _refusal(
        lambda: sw.update_asset_property(
            assetId=assets["claimant"], propertyId=level["claimant"], propertyAlias=alias
        )
    )
    want = (
        "ConflictingOperationException",
        f"Given alias {alias} for property Level with ID {level['claimant']} already in use "
        "by another property or data stream",
    )
    assert got == want, f"claiming a held alias was refused with {got!r}, expected {want!r}"
    _until_active(
        ctx, lambda: sw.describe_asset(assetId=assets["claimant"])["assetStatus"], "claimant"
    )
    claimant_alias = _alias(sw, assets["claimant"], level["claimant"])
    assert claimant_alias is None, f"the refused claimant now carries alias {claimant_alias!r}"
    held = _alias(sw, assets["holder"], level["holder"])
    assert held == alias, f"after the refusal the holder carries {held!r}, expected {alias!r}"

    # An update that names no alias clears the one the property held.
    sw.update_asset_property(assetId=assets["holder"], propertyId=level["holder"])
    _until_active(ctx, lambda: sw.describe_asset(assetId=assets["holder"])["assetStatus"], "holder")
    released = _alias(sw, assets["holder"], level["holder"])
    assert released is None, f"the holder still carries alias {released!r} after clearing it"

    sw.update_asset_property(
        assetId=assets["claimant"], propertyId=level["claimant"], propertyAlias=alias
    )
    _until_active(
        ctx, lambda: sw.describe_asset(assetId=assets["claimant"])["assetStatus"], "claimant"
    )
    claimed = _alias(sw, assets["claimant"], level["claimant"])
    assert claimed == alias, f"the released alias was not taken: claimant carries {claimed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
