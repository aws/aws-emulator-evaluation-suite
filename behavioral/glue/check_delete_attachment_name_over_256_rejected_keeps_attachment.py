"""delete-attachment-name-over-256-rejected-keeps-attachment."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-attachment-name-over-256-rejected-keeps-attachment"
GROUP = "business-context"
SERVICES = ["glue"]

_LINK = "amazon::ReferenceLink"
_MAX_NAME = 256


def _teardown(undo, *gone_codes: str):
    """Run ``undo()``; only the codes that mean the resource is already gone are swallowed."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` meets; an accepted call fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _attachments_until(ctx, glue, asset_id: str, want: set[str]) -> set[str]:
    """The asset's attachment names, re-read until they are ``want``; raises when time runs out."""
    left = ctx.time_left()
    deadline = time.monotonic() + max(20.0, min(90.0, (left or 90.0) - 30.0))
    while True:
        names = set(glue.get_asset(Identifier=asset_id).get("Attachments", {}))
        if names == want:
            return names
        if time.monotonic() > deadline:
            raise AssertionError(f"the asset's attachments stayed {sorted(names)!r}, expected {sorted(want)!r}")
        time.sleep(1.0)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteAttachment with a 257-character AttachmentName is refused and removes nothing, while a
    256-character name, the longest allowed, is attached, read back and then deleted.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/catalog-metadata-forms.html
    """
    glue = ctx.client("glue")
    tag = uuid.uuid4().hex[:8]

    form = f"Sim2realTier{tag}"
    glue.put_form_type(Name=form, Schema=f"structure {form} {{ tier: String }}")
    ctx.on_cleanup(_teardown(lambda: glue.delete_form_type(Identifier=form), "EntityNotFoundException"))

    asset_id = ctx.unique_name("sim2real-attname-")
    glue.put_asset(
        AssetTypeIdentifier=_LINK, Identifier=asset_id, Name=asset_id,
        Forms={_LINK: {"FormTypeIdentifier": _LINK, "Content": json.dumps({"uri": "https://example.com/t"})}},
        ClientToken=str(uuid.uuid4()),
    )
    ctx.on_cleanup(_teardown(lambda: glue.delete_asset(Identifier=asset_id), "EntityNotFoundException"))

    longest = "a" + "b" * (_MAX_NAME - 1)
    glue.put_attachment(
        AssetIdentifier=asset_id, AttachmentName=longest, FormTypeIdentifier=form,
        Content=json.dumps({"tier": "gold"}), ClientToken=str(uuid.uuid4()),
    )
    ctx.on_cleanup(_teardown(
        lambda: glue.delete_attachment(AssetIdentifier=asset_id, AttachmentName=longest),
        "EntityNotFoundException",
    ))
    _attachments_until(ctx, glue, asset_id, {longest})

    over = longest + "b"
    code, message = _refused(lambda: glue.delete_attachment(AssetIdentifier=asset_id, AttachmentName=over))
    assert (code, message) == (
        "InvalidInputException",
        "1 validation error detected: Value at 'attachmentName' failed to satisfy constraint: "
        f"Member must have length less than or equal to {_MAX_NAME}",
    ), (
        f"DeleteAttachment with a {len(over)}-character name answered {(code, message)!r}"
    )

    kept = glue.get_asset(Identifier=asset_id)["Attachments"]
    assert set(kept) == {longest}, f"after the refused delete the asset lists {len(kept)} attachment(s)"
    assert json.loads(kept[longest]["Content"]) == {"tier": "gold"}, (
        f"the attachment content became {kept[longest]['Content']!r}"
    )

    gone = glue.delete_attachment(AssetIdentifier=asset_id, AttachmentName=longest)
    assert gone["AttachmentName"] == longest, (
        f"DeleteAttachment named an attachment of {len(gone.get('AttachmentName', ''))} characters"
    )
    _attachments_until(ctx, glue, asset_id, set())


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
