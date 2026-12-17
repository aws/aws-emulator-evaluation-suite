"""batch-get-iterable-forms-malformed-asset-identifier-not-found."""
from __future__ import annotations

import json

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-iterable-forms-malformed-asset-identifier-not-found"
GROUP = "business-context"
SERVICES = ["glue"]

_LINK_TYPE = "amazon::ReferenceLink"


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


def _error_of(fn) -> tuple[str, str]:
    """Code and message of the error ``fn`` raises; returning normally is itself a failure."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call should have been refused, but it answered {out!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """BatchGetIterableForms answers an AssetIdentifier off its pattern or over 1087 bytes as an
    unknown asset, not a validation error; only an empty one is refused as missing.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/aws-glue-api-catalog-aws-glue-api-semantics.html
    """
    glue = ctx.client("glue")
    # The SDK refuses an empty identifier locally; the service's answer is what is graded.
    unchecked = ctx.client("glue", config=Config(parameter_validation=False))

    asset_id = ctx.unique_name("sim2real-batchget-ids-")
    glue.put_asset(
        AssetTypeIdentifier=_LINK_TYPE,
        Identifier=asset_id,
        Name=asset_id,
        Forms={
            _LINK_TYPE: {
                "FormTypeIdentifier": _LINK_TYPE,
                "Content": json.dumps({"uri": "https://example.com/schema-notes"}),
            }
        },
    )
    ctx.on_cleanup(
        _teardown(lambda: glue.delete_asset(Identifier=asset_id), "EntityNotFoundException")
    )

    def batch_get(identifier: str, client=glue):
        return client.batch_get_iterable_forms(
            AssetIdentifier=identifier, IterableFormName="columns", ItemIdentifiers=["order_id"]
        )

    control = batch_get(asset_id)
    assert control.get("Items") == [], f"the asset's columns returned items {control.get('Items')!r}"
    assert control.get("Errors") == [
        {"ItemIdentifier": "order_id", "Code": "404", "Message": "Item not found"}
    ], f"the absent column on a real asset was reported as {control.get('Errors')!r}"

    off_pattern = f"{asset_id} #draft!"
    code, message = _error_of(lambda: batch_get(off_pattern))
    assert code == "EntityNotFoundException" and message.startswith("Asset not found"), (
        f"an AssetIdentifier with characters outside its pattern answered code {code!r} with a "
        f"message starting {message[:24]!r}"
    )

    oversized = (asset_id + "z" * 1088)[:1088]
    got = _error_of(lambda: batch_get(oversized))
    assert got[0] == "EntityNotFoundException" and got[1].startswith("Asset not found"), (
        f"a 1088-byte AssetIdentifier answered code {got[0]!r} with a {len(got[1])}-character "
        f"message starting {got[1][:80]!r}"
    )

    got = _error_of(lambda: batch_get("", client=unchecked))
    assert got == ("InvalidInputException", "assetIdentifier is required"), (
        f"an empty AssetIdentifier answered {got!r}"
    )

    again = batch_get(asset_id)
    assert again.get("Errors") == control.get("Errors"), (
        f"the real asset's answer changed after the refused calls to {again.get('Errors')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
