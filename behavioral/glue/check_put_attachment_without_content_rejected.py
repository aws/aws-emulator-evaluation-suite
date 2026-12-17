"""put-attachment-without-content-rejected."""
from __future__ import annotations

import json
import uuid

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-attachment-without-content-rejected"
GROUP = "business-context"
SERVICES = ["glue"]

_LINK_TYPE = "amazon::ReferenceLink"
_SLOT = "ownerNote"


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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutAttachment sent without its required Content is refused and attaches nothing to the
    asset; the same attachment carrying Content then reads back on the asset.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/catalog-metadata-forms.html
    """
    glue = ctx.client("glue")
    # The SDK would refuse the request locally; the service's own answer is the subject.
    raw = ctx.client("glue", config=Config(parameter_validation=False))

    form = f"OwnerNote{uuid.uuid4().hex[:10]}"
    glue.put_form_type(Name=form, Schema=f"structure {form} {{ owner: String }}")
    ctx.on_cleanup(_teardown(lambda: glue.delete_form_type(Identifier=form), "EntityNotFoundException"))

    asset = ctx.unique_name("sim2real-noattach-")
    link = {"uri": "https://example.com/handbook/tables.md"}
    glue.put_asset(
        AssetTypeIdentifier=_LINK_TYPE,
        Identifier=asset,
        Name=asset,
        Forms={_LINK_TYPE: {"FormTypeIdentifier": _LINK_TYPE, "Content": json.dumps(link)}},
        ClientToken=str(uuid.uuid4()),
    )
    ctx.on_cleanup(_teardown(lambda: glue.delete_asset(Identifier=asset), "EntityNotFoundException"))

    got = _refusal(lambda: raw.put_attachment(
        AssetIdentifier=asset, AttachmentName=_SLOT, FormTypeIdentifier=form,
        ClientToken=str(uuid.uuid4()),
    ))
    want = (
        "InvalidInputException",
        "1 validation error detected: Value at 'content' failed to satisfy constraint: "
        "Member must not be null",
    )
    assert got == want, f"PutAttachment without Content answered {got!r}, expected {want!r}"

    held = glue.get_asset(Identifier=asset).get("Attachments") or {}
    assert _SLOT not in held, f"the refused PutAttachment left attachments {sorted(held)!r} on the asset"

    note = {"owner": "Jane Doe"}
    glue.put_attachment(
        AssetIdentifier=asset, AttachmentName=_SLOT, FormTypeIdentifier=form,
        Content=json.dumps(note), ClientToken=str(uuid.uuid4()),
    )
    ctx.on_cleanup(_teardown(
        lambda: glue.delete_attachment(AssetIdentifier=asset, AttachmentName=_SLOT),
        "EntityNotFoundException",
    ))
    held = glue.get_asset(Identifier=asset)["Attachments"]
    assert json.loads(held[_SLOT]["Content"]) == note, (
        f"the attachment with Content reads back as {held.get(_SLOT)!r}, expected content {note!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
