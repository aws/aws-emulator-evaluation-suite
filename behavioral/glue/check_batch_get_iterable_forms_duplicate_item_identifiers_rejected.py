"""batch-get-iterable-forms-duplicate-item-identifiers-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-iterable-forms-duplicate-item-identifiers-rejected"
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


def _refusal(fn) -> tuple[str, str]:
    """What ``fn`` was refused with, as ``(code, message)``; a success raises with its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the batch to be refused, but it answered {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """BatchGetIterableForms reports each distinct missing item as its own 404 entry in Errors, and
    refuses the whole request once any ItemIdentifier repeats.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/aws-glue-api-catalog-aws-glue-api-semantics.html
    """
    glue = ctx.client("glue")

    asset_id = ctx.unique_name("sim2real-batch-dupes-")
    glue.put_asset(
        AssetTypeIdentifier=_LINK_TYPE,
        Identifier=asset_id,
        Name=asset_id,
        Forms={
            _LINK_TYPE: {
                "FormTypeIdentifier": _LINK_TYPE,
                "Content": json.dumps({"uri": "https://example.com/columns-guide"}),
            }
        },
    )
    ctx.on_cleanup(
        _teardown(lambda: glue.delete_asset(Identifier=asset_id), "EntityNotFoundException")
    )

    def batch(ids: list[str]):
        return glue.batch_get_iterable_forms(
            AssetIdentifier=asset_id, IterableFormName="columns", ItemIdentifiers=ids
        )

    distinct = ["order_id", "amount", "placed_on"]
    answer = batch(distinct)
    assert answer.get("Items") == [], f"the distinct batch returned items {answer.get('Items')!r}"
    errors = sorted(answer.get("Errors", []), key=lambda e: e.get("ItemIdentifier", ""))
    assert errors == [
        {"ItemIdentifier": ident, "Code": "404", "Message": "Item not found"}
        for ident in sorted(distinct)
    ], f"the distinct batch reported errors {errors!r}"

    got = _refusal(lambda: batch(["order_id", "amount", "order_id"]))
    assert got == ("InvalidInputException", "Duplicate identifiers are not allowed"), (
        f"a batch repeating one ItemIdentifier answered {got!r}"
    )

    single = batch(["amount"])
    assert single.get("Errors") == [
        {"ItemIdentifier": "amount", "Code": "404", "Message": "Item not found"}
    ], f"a one-item batch after the refusal reported {single.get('Errors')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
