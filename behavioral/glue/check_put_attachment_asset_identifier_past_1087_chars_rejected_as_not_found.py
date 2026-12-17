"""put-attachment-asset-identifier-past-1087-chars-rejected-as-not-found."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-attachment-asset-identifier-past-1087-chars-rejected-as-not-found"
GROUP = "business-context"
SERVICES = ["glue"]

_LINK_TYPE = "amazon::ReferenceLink"
_ID_MAX = 1087


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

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
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _poll(read, done, what: str, budget_s: float = 60.0):
    """Re-read until ``done(value)`` holds; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold within {budget_s:.0f}s; last read {value!r}")
        time.sleep(1.0)


def _attachment_names(asset: dict) -> list[str]:
    return sorted(asset.get("Attachments") or {})


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutAttachment accepts an asset identifier of exactly 1087 characters; one of 1088 is refused
    as an unknown asset (EntityNotFoundException), and nothing reaches the asset it extends.

    Reference: https://docs.aws.amazon.com/glue/latest/webapi/API_PutAttachment.html
    """
    glue = ctx.client("glue")
    suffix = uuid.uuid4().hex[:10]

    form = f"Sim2realAudit{suffix}"
    glue.put_form_type(Name=form, Schema=f"structure {form} {{ verdict: String }}")
    ctx.on_cleanup(_teardown(lambda: glue.delete_form_type(Identifier=form), "EntityNotFoundException"))

    base = ctx.unique_name("sim2real-attlen-")
    asset_id = base + "x" * (_ID_MAX - len(base))
    assert len(asset_id) == _ID_MAX, f"built an identifier of {len(asset_id)} chars, expected {_ID_MAX}"
    link = {"uri": "https://example.com/catalog/ledger.md"}
    glue.put_asset(
        AssetTypeIdentifier=_LINK_TYPE,
        Identifier=asset_id,
        Name=base,
        Forms={_LINK_TYPE: {"FormTypeIdentifier": _LINK_TYPE, "Content": json.dumps(link)}},
        ClientToken=str(uuid.uuid4()),
    )
    ctx.on_cleanup(_teardown(lambda: glue.delete_asset(Identifier=asset_id), "EntityNotFoundException"))

    # The legal neighbour: an identifier at the 1087-character limit is accepted.
    accepted = glue.put_attachment(
        AssetIdentifier=asset_id,
        AttachmentName="accepted",
        FormTypeIdentifier=form,
        Content=json.dumps({"verdict": "kept"}),
        ClientToken=str(uuid.uuid4()),
    )
    ctx.on_cleanup(
        _teardown(
            lambda: glue.delete_attachment(AssetIdentifier=asset_id, AttachmentName="accepted"),
            "EntityNotFoundException",
        )
    )
    assert accepted["AssetId"] == asset_id, (
        f"PutAttachment echoed an AssetId of {len(accepted.get('AssetId') or '')} chars, expected the "
        f"{_ID_MAX}-char identifier"
    )
    _poll(
        lambda: glue.get_asset(Identifier=asset_id),
        lambda a: _attachment_names(a) == ["accepted"],
        "GetAsset listing the accepted attachment",
    )

    too_long = asset_id + "y"
    got = _refusal(
        lambda: glue.put_attachment(
            AssetIdentifier=too_long,
            AttachmentName="refused",
            FormTypeIdentifier=form,
            Content=json.dumps({"verdict": "dropped"}),
            ClientToken=str(uuid.uuid4()),
        )
    )
    # The service looks the longer identifier up rather than refusing its length as invalid input.
    # The identifier is the request's own; the rest of the message is compared exactly.
    code, message = got
    shown = message.replace(too_long, "<id>")
    assert (code, shown) == ("EntityNotFoundException", "Asset not found: <id>"), (
        f"a {len(too_long)}-char AssetIdentifier gave {code!r} {shown!r}, "
        "expected 'EntityNotFoundException' 'Asset not found: <id>'"
    )

    asset = glue.get_asset(Identifier=asset_id)
    assert _attachment_names(asset) == ["accepted"], (
        f"after the refused put the {_ID_MAX}-char asset holds attachments {_attachment_names(asset)!r}, "
        "expected only 'accepted'"
    )
    kept = json.loads(asset["Attachments"]["accepted"]["Content"])
    assert kept == {"verdict": "kept"}, f"the accepted attachment now holds {kept!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
