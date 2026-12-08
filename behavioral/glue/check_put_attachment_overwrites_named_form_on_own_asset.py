"""put-attachment-overwrites-named-form-on-own-asset."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-attachment-overwrites-named-form-on-own-asset"
GROUP = "business-context"
SERVICES = ["glue"]

_NOTE = "reviewNote"
_LINK = "amazon::ReferenceLink"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(ctx, read, done, what: str, floor_s: float = 30.0):
    """Re-read until ``done(value)`` holds, within the check's remaining time; raise otherwise."""
    left = ctx.time_left()
    budget = max(floor_s, min(120.0, (left or 120.0) - 20.0))
    deadline = time.monotonic() + budget
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold within {budget:.0f}s; last read {value!r}")
        time.sleep(1.0)


def _content(asset: dict, name: str):
    entry = asset.get("Attachments", {}).get(name)
    return None if entry is None else json.loads(entry["Content"])


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """PutAttachment on an asset stores the form under its name, a second put under the same name
    replaces that form rather than adding one, and the asset's own form is left unchanged.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/catalog-metadata-forms.html
    """
    glue = ctx.client("glue")
    suffix = uuid.uuid4().hex[:10]

    note_form = f"Sim2realReview{suffix}"
    created = glue.put_form_type(
        Name=note_form, Schema=f"structure {note_form} {{ status: String\n reviewer: String }}"
    )
    assert created["Id"] == note_form, f"PutFormType Id was {created['Id']!r}, expected {note_form!r}"
    ctx.on_cleanup(_teardown(lambda: glue.delete_form_type(Identifier=note_form), "EntityNotFoundException"))

    asset_id = ctx.unique_name("sim2real-attach-")
    link = {"uri": "https://example.com/guides/orders.md"}
    glue.put_asset(
        AssetTypeIdentifier=_LINK,
        Identifier=asset_id,
        Name=asset_id,
        Forms={_LINK: {"FormTypeIdentifier": _LINK, "Content": json.dumps(link)}},
        ClientToken=str(uuid.uuid4()),
    )
    ctx.on_cleanup(_teardown(lambda: glue.delete_asset(Identifier=asset_id), "EntityNotFoundException"))

    first = {"status": "draft", "reviewer": "Jane Doe"}
    put1 = glue.put_attachment(
        AssetIdentifier=asset_id,
        AttachmentName=_NOTE,
        FormTypeIdentifier=note_form,
        Content=json.dumps(first),
        ClientToken=str(uuid.uuid4()),
    )
    ctx.on_cleanup(
        _teardown(
            lambda: glue.delete_attachment(AssetIdentifier=asset_id, AttachmentName=_NOTE),
            "EntityNotFoundException",
        )
    )
    assert put1["AssetId"] == asset_id, f"PutAttachment AssetId was {put1.get('AssetId')!r}, expected {asset_id!r}"
    assert put1["AttachmentName"] == _NOTE, f"PutAttachment AttachmentName was {put1.get('AttachmentName')!r}"
    assert put1["FormTypeId"] == note_form, f"PutAttachment FormTypeId was {put1.get('FormTypeId')!r}"

    asset = _until(
        ctx,
        lambda: glue.get_asset(Identifier=asset_id),
        lambda a: _content(a, _NOTE) == first,
        "GetAsset showing the first attachment content",
    )
    assert asset["Attachments"][_NOTE]["FormTypeId"] == note_form, (
        f"attachment FormTypeId was {asset['Attachments'][_NOTE]['FormTypeId']!r}, expected {note_form!r}"
    )

    second = {"status": "approved", "reviewer": "John Doe"}
    put2 = glue.put_attachment(
        AssetIdentifier=asset_id,
        AttachmentName=_NOTE,
        FormTypeIdentifier=note_form,
        Content=json.dumps(second),
        ClientToken=str(uuid.uuid4()),
    )
    assert put2["AttachmentName"] == _NOTE, f"second PutAttachment AttachmentName was {put2.get('AttachmentName')!r}"
    assert put2["AssetId"] == asset_id, f"second PutAttachment AssetId was {put2.get('AssetId')!r}"

    asset = _until(
        ctx,
        lambda: glue.get_asset(Identifier=asset_id),
        lambda a: _content(a, _NOTE) == second,
        "GetAsset showing the overwritten attachment content",
    )
    assert sorted(asset["Attachments"]) == [_NOTE], (
        f"after the overwrite the asset holds attachments {sorted(asset['Attachments'])!r}, expected only {_NOTE!r}"
    )
    kept = json.loads(asset["Forms"][_LINK]["Content"])
    assert kept == link, f"an attachment changed the asset's own form to {kept!r}, expected {link!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
