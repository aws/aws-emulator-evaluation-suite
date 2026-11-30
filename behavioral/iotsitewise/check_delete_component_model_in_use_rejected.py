"""delete-component-model-in-use-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-component-model-in-use-rejected"
GROUP = "composition"
SERVICES = ["iotsitewise"]

_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _uuid_id(value, what):
    """Return ``value`` after asserting it is the lowercase UUID AWS mints for ``what``."""
    assert isinstance(value, str) and _UUID.fullmatch(value), (
        f"{what} is not a lowercase UUID: {type(value).__name__} of length {len(str(value))}"
    )
    return value


def _drop(undo, *gone_codes):
    """Cleanup that runs ``undo`` and re-raises anything but the resource's own not-found."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return go


def _until(read, done, what, budget_s=240.0):
    """Re-read until ``done`` holds for the answer; raise naming ``what`` and the last answer."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {seen!r}")
        time.sleep(2)


def _vanished(read):
    """True once ``read`` answers ResourceNotFoundException."""
    try:
        read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _refusal(call):
    """``(code, message)`` of the refused ``call``; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {answer!r}")


def _settled(sw, model_id, what):
    state = _until(
        lambda: sw.describe_asset_model(assetModelId=model_id)["assetModelStatus"]["state"],
        lambda s: s in ("ACTIVE", "FAILED"), what)
    assert state == "ACTIVE", f"{what} settled in {state!r}, expected 'ACTIVE'"


def _remove_model(sw, model_id):
    sw.delete_asset_model(assetModelId=model_id)
    _until(lambda: _vanished(lambda: sw.describe_asset_model(assetModelId=model_id)), bool,
           "asset model deletion")


def _users(sw, component_id):
    pages = sw.get_paginator("list_composition_relationships").paginate(assetModelId=component_id)
    return sorted(
        (s["assetModelId"], s["assetModelCompositeModelId"], s["assetModelCompositeModelType"])
        for page in pages for s in page["compositionRelationshipSummaries"]
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A component model another model composes cannot be deleted; it stays ACTIVE and listed as
    composed until the composite model is removed, and then the same delete succeeds.
    """
    sw = ctx.client("iotsitewise")

    component_id = _uuid_id(sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-part-"),
        assetModelType="COMPONENT_MODEL",
        assetModelProperties=[{"name": "Speed", "dataType": "DOUBLE", "type": {"measurement": {}}}],
        tags={"sim2real": CHECK},
    )["assetModelId"], "the component model's assetModelId")
    ctx.on_cleanup(_drop(lambda c=component_id: _remove_model(sw, c), "ResourceNotFoundException"))

    parent_id = _uuid_id(sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-line-"), tags={"sim2real": CHECK},
    )["assetModelId"], "the parent model's assetModelId")
    ctx.on_cleanup(_drop(lambda p=parent_id: _remove_model(sw, p), "ResourceNotFoundException"))

    _settled(sw, component_id, "component model activation")
    _settled(sw, parent_id, "parent model activation")
    assert _users(sw, component_id) == [], "a fresh component model already lists composing models"

    composite_id = _uuid_id(sw.create_asset_model_composite_model(
        assetModelId=parent_id,
        assetModelCompositeModelName="Drive",
        assetModelCompositeModelType="CUSTOM",
        composedAssetModelId=component_id,
    )["assetModelCompositeModelId"], "assetModelCompositeModelId")
    _settled(sw, parent_id, "parent model update")

    expected = [(parent_id, composite_id, "CUSTOM")]
    _until(lambda: _users(sw, component_id), lambda got: got == expected,
           "the composing model appearing in ListCompositionRelationships")
    summaries = sw.list_asset_model_composite_models(
        assetModelId=parent_id)["assetModelCompositeModelSummaries"]
    named = [(s["id"], s["name"], s["type"]) for s in summaries]
    assert named == [(composite_id, "Drive", "CUSTOM")], (
        f"ListAssetModelCompositeModels on the parent gave {named!r}"
    )

    got = _refusal(lambda: sw.delete_asset_model(assetModelId=component_id))
    assert got == ("InvalidRequestException", "Component Asset Model is being used."), (
        f"deleting a composed component model gave {got!r}"
    )
    still = sw.describe_asset_model(assetModelId=component_id)["assetModelStatus"]["state"]
    assert still == "ACTIVE", f"the refused delete left the component model {still!r}"
    assert _users(sw, component_id) == expected, "the refused delete changed the composition"

    sw.delete_asset_model_composite_model(
        assetModelId=parent_id, assetModelCompositeModelId=composite_id)
    _settled(sw, parent_id, "parent model update after removing the composite model")
    _until(lambda: _users(sw, component_id), lambda got: got == [],
           "the composition disappearing from ListCompositionRelationships")

    sw.delete_asset_model(assetModelId=component_id)
    _until(lambda: _vanished(lambda: sw.describe_asset_model(assetModelId=component_id)), bool,
           "deletion of the component model once nothing composes it")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
