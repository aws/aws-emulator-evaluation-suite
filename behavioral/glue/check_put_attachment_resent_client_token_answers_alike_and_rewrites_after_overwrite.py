"""put-attachment-resent-client-token-answers-alike-and-rewrites-after-overwrite."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-attachment-resent-client-token-answers-alike-and-rewrites-after-overwrite"
GROUP = "business-context"
SERVICES = ["glue"]

_SLOT = "qualityGate"
_ASSET_TYPE = "amazon::ReferenceLink"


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


def _attached(glue, asset_id: str):
    """(attachment content under the slot or None, sorted attachment names) from GetAsset."""
    asset = glue.get_asset(Identifier=asset_id)
    entries = asset.get("Attachments", {})
    entry = entries.get(_SLOT)
    return (None if entry is None else json.loads(entry["Content"]), sorted(entries))


def _until(ctx, read, done, what: str):
    left = ctx.time_left() or 120.0
    deadline = time.monotonic() + max(20.0, min(90.0, left - 30.0))
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held; last read {value!r}")
        time.sleep(1.0)


def _body(resp: dict) -> dict:
    return {k: v for k, v in resp.items() if k != "ResponseMetadata"}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A PutAttachment resent with its ClientToken and identical parameters answers as the first
    call did; resent after a newer overwrite under another token, it answers alike again and writes
    its own content back over the overwrite.

    Reference: https://docs.aws.amazon.com/glue/latest/webapi/API_PutAttachment.html
    """
    glue = ctx.client("glue")
    tag = uuid.uuid4().hex[:10]

    form = f"Sim2realQualityGate{tag}"
    glue.put_form_type(Name=form, Schema=f"structure {form} {{ grade: String\n owner: String }}")
    ctx.on_cleanup(_teardown(lambda: glue.delete_form_type(Identifier=form), "EntityNotFoundException"))

    asset_id = ctx.unique_name("sim2real-idem-")
    glue.put_asset(
        AssetTypeIdentifier=_ASSET_TYPE, Identifier=asset_id, Name=asset_id,
        Forms={_ASSET_TYPE: {"FormTypeIdentifier": _ASSET_TYPE,
                             "Content": json.dumps({"uri": "https://example.com/runbooks/ingest"})}},
        ClientToken=str(uuid.uuid4()),
    )
    ctx.on_cleanup(_teardown(lambda: glue.delete_asset(Identifier=asset_id), "EntityNotFoundException"))

    token = str(uuid.uuid4())
    amber = {"grade": "amber", "owner": "ingest"}
    request = {"AssetIdentifier": asset_id, "AttachmentName": _SLOT, "FormTypeIdentifier": form,
               "Content": json.dumps(amber), "ClientToken": token}
    first = _body(glue.put_attachment(**request))
    ctx.on_cleanup(_teardown(
        lambda: glue.delete_attachment(AssetIdentifier=asset_id, AttachmentName=_SLOT),
        "EntityNotFoundException"))
    assert first.get("AttachmentName") == _SLOT and first.get("AssetId") == asset_id, (
        f"first PutAttachment answered {first!r}"
    )
    _until(ctx, lambda: _attached(glue, asset_id), lambda v: v[0] == amber, "GetAsset showing the first attachment")

    replay = _body(glue.put_attachment(**request))
    assert replay == first, f"the replay answered {replay!r}, the first call {first!r}"

    green = {"grade": "green", "owner": "ingest"}
    newer = _body(glue.put_attachment(**{**request, "Content": json.dumps(green),
                                         "ClientToken": str(uuid.uuid4())}))
    assert newer.get("AttachmentName") == _SLOT, f"the overwrite answered {newer!r}"
    _until(ctx, lambda: _attached(glue, asset_id), lambda v: v[0] == green, "GetAsset showing the overwrite")

    late = _body(glue.put_attachment(**request))
    assert late == first, f"the late resend answered {late!r}, the first call {first!r}"
    content, names = _until(ctx, lambda: _attached(glue, asset_id), lambda v: v[0] == amber,
                            "GetAsset showing the resent content written over the overwrite")
    assert names == [_SLOT], f"after the late resend the asset holds attachments {names!r}, expected only {_SLOT!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
