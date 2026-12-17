"""put-attachment-iterable-form-without-item-identifier-rejected."""
from __future__ import annotations

import json
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-attachment-iterable-form-without-item-identifier-rejected"
GROUP = "business-context"
SERVICES = ["glue"]

_LINK = "amazon::ReferenceLink"
_COLUMNS = "columns"
_NOTE = "ownerNote"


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
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutAttachment naming an iterable form but no item identifier is refused and leaves the
    asset unchanged, while the same attachment sent without the iterable form lands on the asset.
    The pairing rule is exercised on a reference-link asset, before the named form is resolved.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/catalog-metadata-forms.html
    """
    glue = ctx.client("glue")
    suffix = uuid.uuid4().hex[:10]

    form = f"Sim2realOwnerNote{suffix}"
    glue.put_form_type(Name=form, Schema=f"structure {form} {{ owner: String }}")
    ctx.on_cleanup(_teardown(lambda: glue.delete_form_type(Identifier=form), "EntityNotFoundException"))

    asset_id = ctx.unique_name("sim2real-itemless-")
    link = {"uri": "https://example.com/runbooks/orders.md"}
    glue.put_asset(
        AssetTypeIdentifier=_LINK,
        Identifier=asset_id,
        Name=asset_id,
        Forms={_LINK: {"FormTypeIdentifier": _LINK, "Content": json.dumps(link)}},
    )
    ctx.on_cleanup(_teardown(lambda: glue.delete_asset(Identifier=asset_id), "EntityNotFoundException"))

    before = glue.get_asset(Identifier=asset_id)
    before.pop("ResponseMetadata", None)
    assert json.loads(before["Forms"][_LINK]["Content"]) == link, "the new asset does not hold its reference-link form"

    content = json.dumps({"owner": "Jane Doe"})
    got = _refusal(
        lambda: glue.put_attachment(
            AssetIdentifier=asset_id,
            IterableFormName=_COLUMNS,
            AttachmentName=_NOTE,
            FormTypeIdentifier=form,
            Content=content,
        )
    )
    expected = (
        "InvalidInputException",
        "Both iterableFormName and itemIdentifier must be present to target an item within an iterable "
        "form, or both be absent to target the asset.",
    )
    assert got == expected, f"PutAttachment with no ItemIdentifier answered {got!r}, expected {expected!r}"

    after = glue.get_asset(Identifier=asset_id)
    after.pop("ResponseMetadata", None)
    assert after == before, (
        f"the refused request changed the asset: keys before {sorted(before)!r}, after {sorted(after)!r}"
    )

    ctx.on_cleanup(
        _teardown(
            lambda: glue.delete_attachment(AssetIdentifier=asset_id, AttachmentName=_NOTE),
            "EntityNotFoundException",
        )
    )
    placed = glue.put_attachment(
        AssetIdentifier=asset_id, AttachmentName=_NOTE, FormTypeIdentifier=form, Content=content
    )
    assert placed["AttachmentName"] == _NOTE, f"PutAttachment answered AttachmentName {placed.get('AttachmentName')!r}"

    final = glue.get_asset(Identifier=asset_id)
    assert sorted(final.get("Attachments", {})) == [_NOTE], (
        f"the asset holds attachments {sorted(final.get('Attachments', {}))!r}, expected [{_NOTE!r}]"
    )
    stored = json.loads(final["Attachments"][_NOTE]["Content"])
    assert stored == {"owner": "Jane Doe"}, f"the stored attachment content was {stored!r}"
    kept = json.loads(final["Forms"][_LINK]["Content"])
    assert kept == link, f"the attachment changed the asset's own form to {kept!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
