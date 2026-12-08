"""delete-attachment-removes-only-named-form-from-asset."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-attachment-removes-only-named-form-from-asset"
GROUP = "business-context"
SERVICES = ["glue"]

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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a call that succeeds raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded with {result!r}")


def _attachment_names(ctx, glue, asset_id: str, want: list[str]) -> list[str]:
    """GetAsset's attachment names, re-read until they equal ``want`` or the time runs out."""
    left = ctx.time_left()
    deadline = time.monotonic() + max(30.0, min(120.0, (left or 120.0) - 20.0))
    while True:
        names = sorted(glue.get_asset(Identifier=asset_id).get("Attachments", {}))
        if names == want or time.monotonic() > deadline:
            return names
        time.sleep(1.0)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DeleteAttachment removes the named form and leaves the asset's other attachment in place; the
    removed name is then not found on a second delete, and a new put may reuse it.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/catalog-metadata-forms.html
    """
    glue = ctx.client("glue")
    suffix = uuid.uuid4().hex[:10]

    form = f"Sim2realLabel{suffix}"
    made = glue.put_form_type(Name=form, Schema=f"structure {form} {{ label: String }}")
    assert made["Id"] == form, f"PutFormType Id was {made['Id']!r}, expected {form!r}"
    ctx.on_cleanup(_teardown(lambda: glue.delete_form_type(Identifier=form), "EntityNotFoundException"))

    asset_id = ctx.unique_name("sim2real-detach-")
    glue.put_asset(
        AssetTypeIdentifier=_LINK,
        Identifier=asset_id,
        Name=asset_id,
        Forms={_LINK: {"FormTypeIdentifier": _LINK, "Content": json.dumps({"uri": "https://example.com/a"})}},
        ClientToken=str(uuid.uuid4()),
    )
    ctx.on_cleanup(_teardown(lambda: glue.delete_asset(Identifier=asset_id), "EntityNotFoundException"))

    for name, label in (("keepMe", "kept"), ("dropMe", "dropped")):
        glue.put_attachment(
            AssetIdentifier=asset_id,
            AttachmentName=name,
            FormTypeIdentifier=form,
            Content=json.dumps({"label": label}),
            ClientToken=str(uuid.uuid4()),
        )
        ctx.on_cleanup(
            _teardown(
                lambda n=name: glue.delete_attachment(AssetIdentifier=asset_id, AttachmentName=n),
                "EntityNotFoundException",
            )
        )
    names = _attachment_names(ctx, glue, asset_id, ["dropMe", "keepMe"])
    assert names == ["dropMe", "keepMe"], f"after two puts the asset lists attachments {names!r}"

    gone = glue.delete_attachment(AssetIdentifier=asset_id, AttachmentName="dropMe")
    assert gone["AssetId"] == asset_id, f"DeleteAttachment AssetId was {gone.get('AssetId')!r}, expected {asset_id!r}"
    assert gone["AttachmentName"] == "dropMe", (
        f"DeleteAttachment AttachmentName was {gone.get('AttachmentName')!r}, expected 'dropMe'"
    )

    names = _attachment_names(ctx, glue, asset_id, ["keepMe"])
    assert names == ["keepMe"], f"after deleting dropMe the asset lists attachments {names!r}, expected ['keepMe']"
    kept = json.loads(glue.get_asset(Identifier=asset_id)["Attachments"]["keepMe"]["Content"])
    assert kept == {"label": "kept"}, f"the remaining attachment's content became {kept!r}"

    got = _refusal(lambda: glue.delete_attachment(AssetIdentifier=asset_id, AttachmentName="dropMe"))
    # AWS answers this not-found with an empty JSON object as its message.
    assert got == ("EntityNotFoundException", "{}"), (
        f"a second delete of dropMe answered {got!r}"
    )

    glue.put_attachment(
        AssetIdentifier=asset_id,
        AttachmentName="dropMe",
        FormTypeIdentifier=form,
        Content=json.dumps({"label": "again"}),
        ClientToken=str(uuid.uuid4()),
    )
    names = _attachment_names(ctx, glue, asset_id, ["dropMe", "keepMe"])
    assert names == ["dropMe", "keepMe"], f"re-putting the deleted name left attachments {names!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
