"""put-attachment-iterable-form-name-out-of-bounds-rejected."""
from __future__ import annotations

import json
import time
import uuid

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-attachment-iterable-form-name-out-of-bounds-rejected"
GROUP = "business-context"
SERVICES = ["glue"]

_LINK_TYPE = "amazon::ReferenceLink"
_NAME_PATTERN = "^[a-zA-Z][a-zA-Z0-9_]*(::[a-zA-Z][a-zA-Z0-9_]*)?$"
_PATTERN_FAILURE = (
    "Value at 'iterableFormName' failed to satisfy constraint: "
    f"Member must satisfy regular expression pattern: {_NAME_PATTERN}"
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises.

    Only the resource's own ``not_found`` codes mean it is gone.
    """

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal_of(fn) -> tuple[str, str]:
    """The ``(code, message)`` pair ``fn`` is refused with; a call that succeeds raises."""
    try:
        reply = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded with {reply!r}")


def _names_once_settled(ctx, glue, asset_id: str, want: set[str]) -> set[str]:
    """Attachment names on the asset, re-read until they equal ``want`` or the deadline passes."""
    left = ctx.time_left() or 120.0
    deadline = time.monotonic() + max(20.0, min(90.0, left - 30.0))
    while True:
        names = set(glue.get_asset(Identifier=asset_id).get("Attachments", {}))
        if names == want or time.monotonic() > deadline:
            return names
        time.sleep(1.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutAttachment refuses an IterableFormName that is empty, over 256 bytes or off its pattern;
    a 256-byte name passes those bounds and is refused only as an unknown form, and a supported
    form naming an absent item is refused as not found; no refused put adds an attachment.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/aws-glue-api-catalog-aws-glue-api-semantics.html
    """
    glue = ctx.client("glue")
    # The SDK refuses an empty string before sending; the service's own answer is the subject.
    unchecked = ctx.client("glue", config=Config(parameter_validation=False))

    form_type = f"Sim2realTriage{uuid.uuid4().hex[:10]}"
    glue.put_form_type(Name=form_type, Schema=f"structure {form_type} {{ priority: String }}")
    ctx.on_cleanup(
        _teardown(lambda: glue.delete_form_type(Identifier=form_type), "EntityNotFoundException")
    )

    asset_id = ctx.unique_name("sim2real-formname-bounds-")
    glue.put_asset(
        AssetTypeIdentifier=_LINK_TYPE,
        Identifier=asset_id,
        Name=asset_id,
        Forms={
            _LINK_TYPE: {
                "FormTypeIdentifier": _LINK_TYPE,
                "Content": json.dumps({"uri": "https://example.com/triage"}),
            }
        },
    )
    ctx.on_cleanup(
        _teardown(lambda: glue.delete_asset(Identifier=asset_id), "EntityNotFoundException")
    )
    for name in ("triageNote", "itemNote"):
        ctx.on_cleanup(
            _teardown(
                lambda n=name: glue.delete_attachment(AssetIdentifier=asset_id, AttachmentName=n),
                "EntityNotFoundException",
            )
        )

    content = json.dumps({"priority": "high"})

    def put_on_item(form_name: str, client=glue):
        return client.put_attachment(
            AssetIdentifier=asset_id,
            AttachmentName="itemNote",
            IterableFormName=form_name,
            ItemIdentifier="order_id",
            FormTypeIdentifier=form_type,
            Content=content,
        )

    control = glue.put_attachment(
        AssetIdentifier=asset_id,
        AttachmentName="triageNote",
        FormTypeIdentifier=form_type,
        Content=content,
    )
    assert control.get("AttachmentName") == "triageNote", (
        f"the asset-level put answered AttachmentName {control.get('AttachmentName')!r}"
    )

    too_long = "f" * 257
    got = _refusal_of(lambda: put_on_item(too_long))
    assert got == (
        "InvalidInputException",
        "1 validation error detected: Value at 'iterableFormName' failed to satisfy constraint: "
        "Member must have length less than or equal to 256",
    ), f"a 257-byte IterableFormName answered {got!r}"

    got = _refusal_of(lambda: put_on_item("9columns"))
    assert got == ("InvalidInputException", f"1 validation error detected: {_PATTERN_FAILURE}"), (
        f"an IterableFormName starting with a digit answered {got!r}"
    )

    got = _refusal_of(lambda: put_on_item("", client=unchecked))
    assert got == (
        "InvalidInputException",
        f"2 validation errors detected: {_PATTERN_FAILURE}; Value at 'iterableFormName' failed "
        "to satisfy constraint: Member must have length greater than or equal to 1",
    ), f"an empty IterableFormName answered {got!r}"

    at_limit = "f" * 256
    code, message = _refusal_of(lambda: put_on_item(at_limit))
    assert code == "InvalidInputException" and message.startswith("Unknown iterable form"), (
        f"a 256-byte IterableFormName answered code {code!r} with a message starting "
        f"{message[:40]!r}"
    )

    code, message = _refusal_of(lambda: put_on_item("columns"))
    assert code == "EntityNotFoundException" and message.startswith("Item 'order_id' not found"), (
        f"a supported IterableFormName naming an absent item answered {(code, message)!r}"
    )

    names = _names_once_settled(ctx, glue, asset_id, {"triageNote"})
    assert names == {"triageNote"}, (
        f"after the refused puts the asset lists attachments {sorted(names)!r}, "
        "expected only ['triageNote']"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
