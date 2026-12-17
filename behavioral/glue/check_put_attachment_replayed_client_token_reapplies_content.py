"""put-attachment-replayed-client-token-reapplies-content."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-attachment-replayed-client-token-reapplies-content"
GROUP = "business-context"
SERVICES = ["glue"]

# AWS-defined asset type; the Data Catalog offers no call that creates asset types.
_KIND = "amazon::ReferenceLink"
_SLOT = "stewardNote"


def _undo(call, *gone: str):
    """Teardown wrapper: swallow only the resource's own not-found codes."""

    def _go() -> None:
        try:
            call()
        except ClientError as err:
            if err.response["Error"]["Code"] not in gone:
                raise

    return _go


def _slot(glue, asset_id: str) -> dict | None:
    entry = (glue.get_asset(Identifier=asset_id).get("Attachments") or {}).get(_SLOT)
    return None if entry is None else {"form": entry["FormTypeId"], **json.loads(entry["Content"])}


def _until(glue, asset_id: str, want: dict) -> None:
    """Re-read the slot until it equals ``want``; raises with the last value if it never does."""
    deadline = time.monotonic() + 60.0
    while True:
        seen = _slot(glue, asset_id)
        if seen == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"the slot never read {want!r}; last read {seen!r}")
        time.sleep(1.0)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """PutAttachment resent with its first ClientToken after a later put overwrote the slot is
    applied again: the slot goes back to the first request's content, so writes stay last-wins.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/catalog-metadata-forms.html
    """
    glue = ctx.client("glue")
    form = "Sim2realSteward" + uuid.uuid4().hex[:10]
    glue.put_form_type(Name=form, Schema=f"structure {form} {{ owner: String }}")
    ctx.on_cleanup(_undo(lambda: glue.delete_form_type(Identifier=form), "EntityNotFoundException"))

    asset = ctx.unique_name("sim2real-idem-asset-")
    glue.put_asset(
        AssetTypeIdentifier=_KIND,
        Identifier=asset,
        Name=asset,
        Forms={_KIND: {"FormTypeIdentifier": _KIND,
                       "Content": json.dumps({"uri": "https://example.com/steward"})}},
    )
    ctx.on_cleanup(_undo(lambda: glue.delete_asset(Identifier=asset), "EntityNotFoundException"))
    ctx.on_cleanup(_undo(
        lambda: glue.delete_attachment(AssetIdentifier=asset, AttachmentName=_SLOT),
        "EntityNotFoundException",
    ))

    first = {"AssetIdentifier": asset, "AttachmentName": _SLOT, "FormTypeIdentifier": form,
             "Content": json.dumps({"owner": "alpha"}), "ClientToken": str(uuid.uuid4())}
    original = glue.put_attachment(**first)
    sent = {"AssetId": asset, "AttachmentName": _SLOT, "FormTypeId": form}
    echoed = {k: original.get(k) for k in sent}
    assert echoed == sent, (
        f"the first put answered {sorted(k for k in sent if echoed[k] != sent[k])} "
        "unlike the asset, slot and form sent"
    )
    _until(glue, asset, {"form": form, "owner": "alpha"})

    glue.put_attachment(AssetIdentifier=asset, AttachmentName=_SLOT, FormTypeIdentifier=form,
                        Content=json.dumps({"owner": "beta"}), ClientToken=str(uuid.uuid4()))
    _until(glue, asset, {"form": form, "owner": "beta"})

    replay = glue.put_attachment(**first)
    echoed = {k: replay.get(k) for k in sent}
    assert echoed == sent, (
        f"the replay answered {sorted(k for k in sent if echoed[k] != sent[k])} "
        "unlike the asset, slot and form sent"
    )
    _until(glue, asset, {"form": form, "owner": "alpha"})


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
