"""delete-attachment-asset-identifier-past-1087-not-found-rejected."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-attachment-asset-identifier-past-1087-not-found-rejected"
GROUP = "business-context"
SERVICES = ["glue"]

# Built-in asset type every Glue Data Catalog offers for reference-link assets.
_REFERENCE_LINK = "amazon::ReferenceLink"
_ID_MAX = 1087


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` fails with; a success raises instead."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to fail but returned {out!r}")


def _attachments_until(ctx, glue, asset_id: str, want: list[str]) -> list[str]:
    """Sorted attachment names of the asset, re-read until they equal ``want`` or time is short."""
    deadline = time.monotonic() + max(20.0, min(90.0, (ctx.time_left() or 90.0) - 30.0))
    while True:
        seen = sorted(glue.get_asset(Identifier=asset_id).get("Attachments", {}))
        if seen == want or time.monotonic() > deadline:
            return seen
        time.sleep(1.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteAttachment answers an AssetIdentifier one character past 1087 as an unknown asset and
    leaves the attachment in place, while the delete naming the 1087-character asset id removes it.

    Reference: https://docs.aws.amazon.com/glue/latest/webapi/API_DeleteAttachment.html
    """
    glue = ctx.client("glue")
    tail = uuid.uuid4().hex[:12]

    form = f"Sim2realNote{tail}"
    glue.put_form_type(Name=form, Schema=f"structure {form} {{ note: String }}")
    ctx.on_cleanup(_teardown(lambda: glue.delete_form_type(Identifier=form), "EntityNotFoundException"))

    stem = ctx.unique_name("sim2real-longid-")
    asset_id = (stem + "-" + "z" * _ID_MAX)[:_ID_MAX]
    assert len(asset_id) == _ID_MAX, f"built an asset id of {len(asset_id)} characters"
    made = glue.put_asset(
        AssetTypeIdentifier=_REFERENCE_LINK,
        Identifier=asset_id,
        Name=stem,
        Forms={
            _REFERENCE_LINK: {
                "FormTypeIdentifier": _REFERENCE_LINK,
                "Content": json.dumps({"uri": "https://example.com/doc"}),
            }
        },
    )
    ctx.on_cleanup(_teardown(lambda: glue.delete_asset(Identifier=asset_id), "EntityNotFoundException"))
    assert made["Id"] == asset_id, f"PutAsset echoed an id of {len(made['Id'])} characters, expected {_ID_MAX}"

    glue.put_attachment(
        AssetIdentifier=asset_id,
        AttachmentName="reviewNote",
        FormTypeIdentifier=form,
        Content=json.dumps({"note": "kept until deleted"}),
    )
    ctx.on_cleanup(
        _teardown(
            lambda: glue.delete_attachment(AssetIdentifier=asset_id, AttachmentName="reviewNote"),
            "EntityNotFoundException",
        )
    )
    seen = _attachments_until(ctx, glue, asset_id, ["reviewNote"])
    assert seen == ["reviewNote"], f"after PutAttachment the asset lists attachments {seen!r}"

    too_long = asset_id + "z"
    code, message = _refused(
        lambda: glue.delete_attachment(AssetIdentifier=too_long, AttachmentName="reviewNote")
    )
    assert code == "EntityNotFoundException", (
        f"DeleteAttachment with a 1088-character AssetIdentifier answered {code!r}"
    )
    assert message.startswith("Asset not found: ") and message.endswith("zzzzzzzzzzzzzzzz"), (
        f"DeleteAttachment's not-found message of {len(message)} characters is not an asset-not-found message"
    )
    # The message names the asset it could not find by the id's unique stem.
    assert f": {stem}-" in message, "DeleteAttachment's not-found message does not name the 1088-character id"

    seen = sorted(glue.get_asset(Identifier=asset_id).get("Attachments", {}))
    assert seen == ["reviewNote"], f"after the refused delete the asset lists attachments {seen!r}"

    gone = glue.delete_attachment(AssetIdentifier=asset_id, AttachmentName="reviewNote")
    assert gone["AssetId"] == asset_id, (
        f"DeleteAttachment echoed an AssetId of {len(gone.get('AssetId', ''))} characters, expected {_ID_MAX}"
    )
    assert gone["AttachmentName"] == "reviewNote", f"DeleteAttachment echoed {gone.get('AttachmentName')!r}"
    seen = _attachments_until(ctx, glue, asset_id, [])
    assert seen == [], f"after the 1087-character delete the asset still lists {seen!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
