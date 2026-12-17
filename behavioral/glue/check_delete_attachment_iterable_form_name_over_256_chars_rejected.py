"""delete-attachment-iterable-form-name-over-256-chars-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-attachment-iterable-form-name-over-256-chars-rejected"
GROUP = "validation"
SERVICES = ["glue"]

_MAX_FORM_NAME = 256
_LINK = "amazon::ReferenceLink"
_NOTE = "steward"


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
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _notes(glue, asset: str) -> dict:
    """The asset's attachments as {name: parsed content}, read through GetAsset."""
    held = glue.get_asset(Identifier=asset).get("Attachments", {})
    return {name: json.loads(entry["Content"]) for name, entry in held.items()}


def _until(ctx, read, want, what: str):
    """Re-read until ``read()`` equals ``want``, within the check's remaining time."""
    deadline = time.monotonic() + max(30.0, min(120.0, (ctx.time_left() or 120.0) - 30.0))
    while True:
        value = read()
        if value == want:
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: expected {want!r}, last read {value!r}")
        time.sleep(2.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DeleteAttachment refuses a 257-character IterableFormName on its length, a 256-character one
    only as an unknown form, and keeps the attachment that a delete without one then removes.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/catalog-metadata-forms.html
    """
    glue = ctx.client("glue")
    seed = ctx.unique_name("sim2real-attdel-")
    form_type = "Steward" + "".join(ch for ch in seed if ch.isalnum())
    content = {"owner": "data-platform"}

    glue.put_form_type(Name=form_type, Schema=f"structure {form_type} {{ owner: String }}")
    ctx.on_cleanup(
        _teardown(lambda f=form_type: glue.delete_form_type(Identifier=f), "EntityNotFoundException")
    )
    glue.put_asset(
        AssetTypeIdentifier=_LINK,
        Identifier=seed,
        Name=seed,
        Forms={_LINK: {"FormTypeIdentifier": _LINK, "Content": json.dumps({"uri": "https://example.com/a.md"})}},
    )
    ctx.on_cleanup(_teardown(lambda a=seed: glue.delete_asset(Identifier=a), "EntityNotFoundException"))

    glue.put_attachment(
        AssetIdentifier=seed, AttachmentName=_NOTE, FormTypeIdentifier=form_type, Content=json.dumps(content)
    )
    ctx.on_cleanup(
        _teardown(
            lambda a=seed: glue.delete_attachment(AssetIdentifier=a, AttachmentName=_NOTE),
            "EntityNotFoundException",
        )
    )
    _until(ctx, lambda: _notes(glue, seed), {_NOTE: content}, "the attachment readable on the asset")

    at_limit = "c" + "o" * (_MAX_FORM_NAME - 1)
    too_long = at_limit + "o"
    assert (len(at_limit), len(too_long)) == (_MAX_FORM_NAME, _MAX_FORM_NAME + 1), (
        f"built form names of {len(at_limit)} and {len(too_long)} characters"
    )

    # The legal neighbour: 256 characters clears the length bound and fails only to resolve.
    code, message = _refusal(
        lambda: glue.delete_attachment(
            AssetIdentifier=seed, IterableFormName=at_limit, ItemIdentifier="item", AttachmentName=_NOTE
        )
    )
    unknown = f"Unknown iterable form: {at_limit}. Supported: columns, fields, tags"
    assert (code, message) == ("InvalidInputException", unknown), (
        f"a 256-char IterableFormName gave {code!r}: {message!r}"
    )

    # One character more is refused by the length bound itself.
    code, message = _refusal(
        lambda: glue.delete_attachment(
            AssetIdentifier=seed, IterableFormName=too_long, ItemIdentifier="item", AttachmentName=_NOTE
        )
    )
    assert code == "InvalidInputException", f"a 257-char IterableFormName gave {code!r}: {message!r}"
    expected = (
        "1 validation error detected: Value at 'iterableFormName' failed to satisfy constraint: "
        "Member must have length less than or equal to 256"
    )
    assert message == expected, f"refusal message was {message!r}, expected {expected!r}"

    # The refused delete removed nothing.
    kept = _notes(glue, seed)
    assert kept == {_NOTE: content}, f"after the refusal the asset's attachments read {kept!r}"

    # The same delete without the iterable form succeeds, and the attachment is gone.
    gone = glue.delete_attachment(AssetIdentifier=seed, AttachmentName=_NOTE)
    assert gone["AssetId"] == seed, f"DeleteAttachment answered for an AssetId of {len(gone['AssetId'])} chars"
    _until(ctx, lambda: _notes(glue, seed), {}, "no attachment left on the asset")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
