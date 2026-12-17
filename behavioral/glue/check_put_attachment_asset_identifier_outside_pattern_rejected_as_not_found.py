"""put-attachment-asset-identifier-outside-pattern-rejected-as-not-found."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-attachment-asset-identifier-outside-pattern-rejected-as-not-found"
GROUP = "business-context"
SERVICES = ["glue"]

_LINK_TYPE = "amazon::ReferenceLink"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _wait_for(read, done, what: str, budget_s: float = 60.0):
    """Re-read until ``done(value)`` holds; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold within {budget_s:.0f}s; last read {value!r}")
        time.sleep(1.0)


def _names(asset: dict) -> list[str]:
    return sorted(asset.get("Attachments") or {})


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutAttachment takes an asset identifier using every punctuation its pattern allows; one
    with a character outside it is refused as an unknown asset, and the asset's attachments stay.

    Reference: https://docs.aws.amazon.com/glue/latest/webapi/API_PutAttachment.html
    """
    glue = ctx.client("glue")
    suffix = uuid.uuid4().hex[:10]

    form = f"Sim2realMark{suffix}"
    glue.put_form_type(Name=form, Schema=f"structure {form} {{ label: String }}")
    ctx.on_cleanup(_teardown(lambda: glue.delete_form_type(Identifier=form), "EntityNotFoundException"))

    # Hyphen, colon, slash, dot, underscore and asterisk are all inside the identifier pattern.
    asset_id = ctx.unique_name("sim2real-attpat-") + ":zone/area.part_one*"
    link = {"uri": "https://example.com/catalog/inventory.md"}
    glue.put_asset(
        AssetTypeIdentifier=_LINK_TYPE,
        Identifier=asset_id,
        Name=f"sim2real-attpat-{suffix}",
        Forms={_LINK_TYPE: {"FormTypeIdentifier": _LINK_TYPE, "Content": json.dumps(link)}},
        ClientToken=str(uuid.uuid4()),
    )
    ctx.on_cleanup(_teardown(lambda: glue.delete_asset(Identifier=asset_id), "EntityNotFoundException"))

    put = glue.put_attachment(
        AssetIdentifier=asset_id,
        AttachmentName="first",
        FormTypeIdentifier=form,
        Content=json.dumps({"label": "kept"}),
        ClientToken=str(uuid.uuid4()),
    )
    ctx.on_cleanup(
        _teardown(
            lambda: glue.delete_attachment(AssetIdentifier=asset_id, AttachmentName="first"),
            "EntityNotFoundException",
        )
    )
    assert put["AssetId"] == asset_id, f"PutAttachment echoed AssetId {put.get('AssetId')!r}, expected {asset_id!r}"
    _wait_for(
        lambda: glue.get_asset(Identifier=asset_id),
        lambda a: _names(a) == ["first"],
        "GetAsset listing the accepted attachment",
    )

    bad_id = asset_id + "#"
    got = _refusal(
        lambda: glue.put_attachment(
            AssetIdentifier=bad_id,
            AttachmentName="second",
            FormTypeIdentifier=form,
            Content=json.dumps({"label": "dropped"}),
            ClientToken=str(uuid.uuid4()),
        )
    )
    # The service looks the identifier up rather than refusing its character set as invalid input.
    # The identifier is the request's own; the rest of the message is compared exactly.
    code, message = got
    shown = message.replace(bad_id, "<id>")
    assert (code, shown) == ("EntityNotFoundException", "Asset not found: <id>"), (
        f"an AssetIdentifier ending in '#' gave {code!r} {shown!r}, "
        "expected 'EntityNotFoundException' 'Asset not found: <id>'"
    )

    asset = glue.get_asset(Identifier=asset_id)
    assert _names(asset) == ["first"], (
        f"after the refused put the asset holds attachments {_names(asset)!r}, expected only 'first'"
    )
    content = json.loads(asset["Attachments"]["first"]["Content"])
    assert content == {"label": "kept"}, f"the accepted attachment now holds {content!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
