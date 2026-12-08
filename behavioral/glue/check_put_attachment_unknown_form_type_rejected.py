"""put-attachment-unknown-form-type-rejected."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-attachment-unknown-form-type-rejected"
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


def _stored(ctx, glue, asset_id: str):
    """The tierInfo attachment's content, re-read until present or the time runs out."""
    left = ctx.time_left()
    deadline = time.monotonic() + max(30.0, min(120.0, (left or 120.0) - 20.0))
    while True:
        entry = glue.get_asset(Identifier=asset_id).get("Attachments", {}).get("tierInfo")
        if entry is not None or time.monotonic() > deadline:
            return None if entry is None else json.loads(entry["Content"])
        time.sleep(1.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutAttachment naming a form type that does not exist is refused and attaches nothing, while
    the same put naming the check's own form type succeeds on the same asset.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/catalog-metadata-forms.html
    """
    glue = ctx.client("glue")
    suffix = uuid.uuid4().hex[:10]
    real_form = f"Sim2realTier{suffix}"
    absent_form = f"Sim2realAbsent{suffix}"

    made = glue.put_form_type(Name=real_form, Schema=f"structure {real_form} {{ tier: String }}")
    assert made["Id"] == real_form, f"PutFormType Id was {made['Id']!r}, expected {real_form!r}"
    ctx.on_cleanup(_teardown(lambda: glue.delete_form_type(Identifier=real_form), "EntityNotFoundException"))

    asset_id = ctx.unique_name("sim2real-badform-")
    glue.put_asset(
        AssetTypeIdentifier=_LINK,
        Identifier=asset_id,
        Name=asset_id,
        Forms={_LINK: {"FormTypeIdentifier": _LINK, "Content": json.dumps({"uri": "https://example.com/b"})}},
        ClientToken=str(uuid.uuid4()),
    )
    ctx.on_cleanup(_teardown(lambda: glue.delete_asset(Identifier=asset_id), "EntityNotFoundException"))
    ctx.on_cleanup(
        _teardown(
            lambda: glue.delete_attachment(AssetIdentifier=asset_id, AttachmentName="tierInfo"),
            "EntityNotFoundException",
        )
    )

    got = _refusal(
        lambda: glue.put_attachment(
            AssetIdentifier=asset_id,
            AttachmentName="tierInfo",
            FormTypeIdentifier=absent_form,
            Content=json.dumps({"tier": "gold"}),
            ClientToken=str(uuid.uuid4()),
        )
    )
    code, message = got[0], got[1].replace(ctx.account, "<account>")
    assert (code, message) == (
        "InvalidInputException",
        f"Unknown form type: Type Form#glue_<account>#{absent_form} is not registered",
    ), f"PutAttachment with an unknown form type answered {(code, message)!r}"
    after = glue.get_asset(Identifier=asset_id).get("Attachments", {})
    assert "tierInfo" not in after, f"the refused put still attached {after.get('tierInfo')!r}"

    ok = glue.put_attachment(
        AssetIdentifier=asset_id,
        AttachmentName="tierInfo",
        FormTypeIdentifier=real_form,
        Content=json.dumps({"tier": "gold"}),
        ClientToken=str(uuid.uuid4()),
    )
    assert ok["FormTypeId"] == real_form, f"the control put's FormTypeId was {ok.get('FormTypeId')!r}"
    stored = _stored(ctx, glue, asset_id)
    assert stored == {"tier": "gold"}, f"the control put stored {stored!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
