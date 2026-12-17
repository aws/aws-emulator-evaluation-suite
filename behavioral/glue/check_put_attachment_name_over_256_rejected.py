"""put-attachment-name-over-256-rejected."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-attachment-name-over-256-rejected"
GROUP = "business-context-limits"
SERVICES = ["glue"]

_NAME_MAX = 256
_LINK_TYPE = "amazon::ReferenceLink"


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


def _refusal(call):
    """``(code, message)`` of the error ``call`` raises; a success raises, quoting the response."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _attachments_with(ctx, glue, asset_id: str, want: str) -> dict:
    """GetAsset's attachments, re-read until ``want`` is among them or the time runs out."""
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(10.0, min(60.0, left - 30.0)))
    while True:
        attached = glue.get_asset(Identifier=asset_id).get("Attachments") or {}
        if want in attached:
            return attached
        if time.monotonic() > deadline:
            raise AssertionError(f"the asset never showed attachment {want[:20]!r}...; it held {len(attached)}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutAttachment stores an attachment whose name is exactly 256 characters under that name,
    and refuses a 257-character AttachmentName with InvalidInputException, attaching nothing.

    Reference: https://docs.aws.amazon.com/glue/latest/webapi/API_PutAttachment.html
    Reference: https://docs.aws.amazon.com/glue/latest/dg/catalog-metadata-forms.html
    """
    glue = ctx.client("glue")
    token = uuid.uuid4().hex[:12]

    form = f"Sim2realOwner{token}"
    glue.put_form_type(Name=form, Schema=f"structure {form} {{ team: String }}")
    ctx.on_cleanup(_teardown(lambda: glue.delete_form_type(Identifier=form), "EntityNotFoundException"))

    asset_id = ctx.unique_name("sim2real-attname-")
    glue.put_asset(
        AssetTypeIdentifier=_LINK_TYPE,
        Identifier=asset_id,
        Name=asset_id,
        Forms={_LINK_TYPE: {"FormTypeIdentifier": _LINK_TYPE,
                            "Content": json.dumps({"uri": "https://example.com/catalog/sales.md"})}},
    )
    ctx.on_cleanup(_teardown(lambda: glue.delete_asset(Identifier=asset_id), "EntityNotFoundException"))

    longest = ("owner" + token + "z" * _NAME_MAX)[:_NAME_MAX]
    body = json.dumps({"team": "finance-analytics"})
    glue.put_attachment(AssetIdentifier=asset_id, AttachmentName=longest, FormTypeIdentifier=form, Content=body)
    ctx.on_cleanup(_teardown(
        lambda: glue.delete_attachment(AssetIdentifier=asset_id, AttachmentName=longest), "EntityNotFoundException"
    ))

    past = longest + "z"
    code, message = _refusal(
        lambda: glue.put_attachment(AssetIdentifier=asset_id, AttachmentName=past, FormTypeIdentifier=form,
                                    Content=body)
    )
    assert code == "InvalidInputException", f"a {_NAME_MAX + 1}-character AttachmentName was refused with {code!r}"
    expected = (
        "1 validation error detected: Value at 'attachmentName' failed to satisfy constraint: "
        f"Member must have length less than or equal to {_NAME_MAX}"
    )
    assert message == expected, f"the refusal message was {message!r}, expected {expected!r}"

    attached = _attachments_with(ctx, glue, asset_id, longest)
    assert sorted(attached) == [longest], (
        f"the asset holds {len(attached)} attachment(s) with name lengths {sorted(len(n) for n in attached)!r}, "
        f"expected only the {_NAME_MAX}-character one"
    )
    assert json.loads(attached[longest]["Content"]) == {"team": "finance-analytics"}, (
        f"the attachment stored at the maximum name length holds {attached[longest].get('Content')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
