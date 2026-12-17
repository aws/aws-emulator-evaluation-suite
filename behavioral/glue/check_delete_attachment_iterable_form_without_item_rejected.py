"""delete-attachment-iterable-form-without-item-rejected."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-attachment-iterable-form-without-item-rejected"
GROUP = "business-context"
SERVICES = ["glue"]

_LINK_TYPE = "amazon::ReferenceLink"
_PAIRING_RULE = (
    "Both iterableFormName and itemIdentifier must be present to target an item within an "
    "iterable form, or both be absent to target the asset."
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises.

    Only the resource's own ``not_found`` codes mean it is gone.
    """

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _attachments_until(ctx, glue, asset_id: str, expected: set[str]) -> dict:
    """The asset's Attachments map, re-read until its names equal ``expected`` or time runs out."""
    left = ctx.time_left() or 120.0
    deadline = time.monotonic() + max(20.0, min(90.0, left - 30.0))
    while True:
        found = glue.get_asset(Identifier=asset_id).get("Attachments", {})
        if set(found) == expected or time.monotonic() > deadline:
            return found
        time.sleep(1.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteAttachment naming only one of IterableFormName and ItemIdentifier is refused and the
    asset's attachment survives; with neither, the same delete removes it from the asset.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/aws-glue-api-catalog-aws-glue-api-semantics.html
    """
    glue = ctx.client("glue")

    form_type = f"Sim2realReview{uuid.uuid4().hex[:10]}"
    glue.put_form_type(Name=form_type, Schema=f"structure {form_type} {{ verdict: String }}")
    ctx.on_cleanup(
        _teardown(lambda: glue.delete_form_type(Identifier=form_type), "EntityNotFoundException")
    )

    asset_id = ctx.unique_name("sim2real-unpaired-delete-")
    glue.put_asset(
        AssetTypeIdentifier=_LINK_TYPE,
        Identifier=asset_id,
        Name=asset_id,
        Forms={
            _LINK_TYPE: {
                "FormTypeIdentifier": _LINK_TYPE,
                "Content": json.dumps({"uri": "https://example.com/runbook"}),
            }
        },
    )
    ctx.on_cleanup(
        _teardown(lambda: glue.delete_asset(Identifier=asset_id), "EntityNotFoundException")
    )

    glue.put_attachment(
        AssetIdentifier=asset_id,
        AttachmentName="reviewNote",
        FormTypeIdentifier=form_type,
        Content=json.dumps({"verdict": "approved"}),
    )
    ctx.on_cleanup(
        _teardown(
            lambda: glue.delete_attachment(AssetIdentifier=asset_id, AttachmentName="reviewNote"),
            "EntityNotFoundException",
        )
    )
    present = _attachments_until(ctx, glue, asset_id, {"reviewNote"})
    assert set(present) == {"reviewNote"}, (
        f"after the asset-level put the asset lists attachments {sorted(present)!r}"
    )

    form_only = _refused(
        lambda: glue.delete_attachment(
            AssetIdentifier=asset_id, AttachmentName="reviewNote", IterableFormName="columns"
        )
    )
    assert form_only == ("InvalidInputException", _PAIRING_RULE), (
        f"a delete naming IterableFormName without ItemIdentifier answered {form_only!r}"
    )

    item_only = _refused(
        lambda: glue.delete_attachment(
            AssetIdentifier=asset_id, AttachmentName="reviewNote", ItemIdentifier="order_id"
        )
    )
    assert item_only == ("InvalidInputException", _PAIRING_RULE), (
        f"a delete naming ItemIdentifier without IterableFormName answered {item_only!r}"
    )

    after_refusals = glue.get_asset(Identifier=asset_id).get("Attachments", {})
    assert set(after_refusals) == {"reviewNote"}, (
        f"the refused deletes changed the attachments to {sorted(after_refusals)!r}"
    )
    kept = json.loads(after_refusals["reviewNote"]["Content"])
    assert kept == {"verdict": "approved"}, f"the surviving attachment's content is {kept!r}"

    removed = glue.delete_attachment(AssetIdentifier=asset_id, AttachmentName="reviewNote")
    assert (removed.get("AssetId"), removed.get("AttachmentName")) == (asset_id, "reviewNote"), (
        f"the asset-level delete answered AssetId/AttachmentName "
        f"{(removed.get('AssetId') == asset_id, removed.get('AttachmentName'))!r}"
    )
    remaining = _attachments_until(ctx, glue, asset_id, set())
    assert remaining == {}, (
        f"after the asset-level delete the asset still lists {sorted(remaining)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
