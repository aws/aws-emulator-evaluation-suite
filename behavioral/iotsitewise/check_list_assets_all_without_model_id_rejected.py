"""list-assets-all-without-model-id-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'list-assets-all-without-model-id-rejected'
GROUP = 'validation'
SERVICES = ['iotsitewise']


def _tolerate_missing(fn) -> None:
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _await_active(read, key: str, budget_s: float = 240.0) -> dict:
    """Poll ``read()`` until ``key`` is ACTIVE; FAILED or the end of the budget raises."""
    deadline = time.monotonic() + budget_s
    while True:
        out = read()
        state = out[key]["state"]
        if state == "ACTIVE":
            return out
        if state == "FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"{key} settled at {state!r}: {out[key].get('error')!r}")
        time.sleep(2)


def _await_missing(read, budget_s: float = 240.0) -> None:
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"resource still readable {budget_s}s after its delete")


def _refused(fn) -> tuple:
    """The (code, message) ``fn`` is refused with; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListAssets with filter ALL needs an asset model id: without one it is refused, and the same
    call naming the model lists exactly that model's assets.
    """
    sw = ctx.client("iotsitewise")
    model_id = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-lar-model-"), tags={"sim2real": CHECK},
    )["assetModelId"]

    def _drop_model() -> None:
        _tolerate_missing(lambda: sw.delete_asset_model(assetModelId=model_id))
        _await_missing(lambda: sw.describe_asset_model(assetModelId=model_id))
    ctx.on_cleanup(_drop_model)
    _await_active(lambda: sw.describe_asset_model(assetModelId=model_id), "assetModelStatus")

    asset_id = sw.create_asset(assetName=ctx.unique_name("sim2real-lar-asset-"),
                               assetModelId=model_id, tags={"sim2real": CHECK})["assetId"]

    def _drop_asset() -> None:
        _tolerate_missing(lambda: sw.delete_asset(assetId=asset_id))
        _await_missing(lambda: sw.describe_asset(assetId=asset_id))
    ctx.on_cleanup(_drop_asset)
    _await_active(lambda: sw.describe_asset(assetId=asset_id), "assetStatus")

    listed = [a["id"] for a in sw.list_assets(filter="ALL", assetModelId=model_id)["assetSummaries"]]
    assert listed == [asset_id], f"ALL for the model listed {len(listed)} asset(s), not its one asset"

    needs_model = ("InvalidRequestException", "AssetModelID is required when listing ALL assets.")
    explicit = _refused(lambda: sw.list_assets(filter="ALL"))
    assert explicit == needs_model, f"filter ALL with no model id was refused with {explicit!r}"
    # The filter defaults to ALL, so leaving it out needs the model id as well.
    implicit = _refused(lambda: sw.list_assets())
    assert implicit == needs_model, f"ListAssets with no filter was refused with {implicit!r}"

    top = {a["id"] for page in sw.get_paginator("list_assets").paginate(filter="TOP_LEVEL")
           for a in page["assetSummaries"]}
    assert asset_id in top, "TOP_LEVEL, which needs no model id, did not list the unparented asset"
    again = [a["id"] for a in sw.list_assets(filter="ALL", assetModelId=model_id)["assetSummaries"]]
    assert again == [asset_id], f"ALL naming the model listed {len(again)} asset(s) after the refusals"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
