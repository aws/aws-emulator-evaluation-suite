"""put-attachment-without-form-type-rejected."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-attachment-without-form-type-rejected"
GROUP = "business-context"
SERVICES = ["glue"]

_LINK_TYPE = "amazon::ReferenceLink"
_KEPT = "ownerNote"
_REFUSED = "auditNote"
_MISSING = ("InvalidInputException", "formTypeIdentifier is required")
_STEADY_READS = 3


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _attachments(glue, asset_id: str) -> dict:
    """The asset's attachments as ``{name: (form type, content)}``, read through GetAsset."""
    return {
        name: (entry["FormTypeId"], json.loads(entry["Content"]))
        for name, entry in glue.get_asset(Identifier=asset_id).get("Attachments", {}).items()
    }


def _attachments_when(glue, asset_id: str, ok, what: str, budget_s: float = 30.0) -> dict:
    """The asset's attachments, re-read until ``ok`` accepts them; raise after ``budget_s``."""
    deadline = time.monotonic() + budget_s
    while True:
        found = _attachments(glue, asset_id)
        if ok(found):
            return found
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held within {budget_s:.0f}s; attachments were {found!r}")
        time.sleep(1.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutAttachment that names no form type is refused, stores nothing under the new name and
    leaves an existing attachment of the same name untouched; adding the form type makes it succeed.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/aws-glue-api-catalog-aws-glue-api-semantics.html
    """
    glue = ctx.client("glue")
    form = f"Sim2realStewardship{uuid.uuid4().hex[:10]}"
    glue.put_form_type(Name=form, Schema=f"structure {form} {{ steward: String\n level: String }}")
    ctx.on_cleanup(_teardown(lambda: glue.delete_form_type(Identifier=form), "EntityNotFoundException"))

    asset_id = ctx.unique_name("sim2real-noformtype-")
    glue.put_asset(
        AssetTypeIdentifier=_LINK_TYPE,
        Identifier=asset_id,
        Name=asset_id,
        Forms={
            _LINK_TYPE: {
                "FormTypeIdentifier": _LINK_TYPE,
                "Content": json.dumps({"uri": "https://example.com/runbooks/billing.md"}),
            }
        },
    )
    ctx.on_cleanup(_teardown(lambda: glue.delete_asset(Identifier=asset_id), "EntityNotFoundException"))

    kept = {"steward": "Mary Major", "level": "gold"}
    glue.put_attachment(
        AssetIdentifier=asset_id, AttachmentName=_KEPT, FormTypeIdentifier=form, Content=json.dumps(kept)
    )
    ctx.on_cleanup(
        _teardown(
            lambda: glue.delete_attachment(AssetIdentifier=asset_id, AttachmentName=_KEPT),
            "EntityNotFoundException",
        )
    )
    _attachments_when(
        glue, asset_id, lambda a: a == {_KEPT: (form, kept)}, "the control attachment appearing on the asset"
    )

    refused = {"steward": "Paulo Santos", "level": "silver"}
    got = _refusal(
        lambda: glue.put_attachment(AssetIdentifier=asset_id, AttachmentName=_REFUSED, Content=json.dumps(refused))
    )
    assert got == _MISSING, f"PutAttachment with no form type under a new name gave {got!r}, expected {_MISSING!r}"

    overwrite = _refusal(
        lambda: glue.put_attachment(AssetIdentifier=asset_id, AttachmentName=_KEPT, Content=json.dumps(refused))
    )
    assert overwrite == _MISSING, (
        f"PutAttachment with no form type over an existing name gave {overwrite!r}, expected {_MISSING!r}"
    )

    only_kept = {_KEPT: (form, kept)}
    _attachments_when(
        glue, asset_id, lambda a: a == only_kept, "the asset holding only the untouched control attachment"
    )
    for _ in range(_STEADY_READS):
        time.sleep(1.0)
        steady = _attachments(glue, asset_id)
        assert steady == only_kept, (
            f"after the refusals settled the attachments read {steady!r}, expected only {only_kept!r}"
        )

    glue.put_attachment(
        AssetIdentifier=asset_id,
        AttachmentName=_REFUSED,
        FormTypeIdentifier=form,
        Content=json.dumps(refused),
    )
    ctx.on_cleanup(
        _teardown(
            lambda: glue.delete_attachment(AssetIdentifier=asset_id, AttachmentName=_REFUSED),
            "EntityNotFoundException",
        )
    )
    _attachments_when(
        glue,
        asset_id,
        lambda a: a == {_KEPT: (form, kept), _REFUSED: (form, refused)},
        "both attachments present once the form type is named",
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
