"""list-iterable-forms-max-results-out-of-range-rejected."""
from __future__ import annotations

import json

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-iterable-forms-max-results-out-of-range-rejected"
GROUP = "business-context"
SERVICES = ["glue"]

_LINK_TYPE = "amazon::ReferenceLink"
_RANGE_PREFIX = (
    "1 validation error detected: Value at 'maxResults' failed to satisfy constraint: "
    "Member must have value"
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


def _rejection(fn) -> tuple[str, str]:
    """``(code, message)`` from the refusal of ``fn``; a successful call raises instead."""
    try:
        page = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the list was expected to be refused, but it returned {page!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListIterableForms accepts MaxResults 1 and 1000 on an asset's columns and refuses 0 and 1001
    with the range bound each one breaks.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/aws-glue-api-catalog-aws-glue-api-semantics.html
    """
    glue = ctx.client("glue")
    # The SDK enforces the lower bound locally; the service's own range check is the subject.
    unchecked = ctx.client("glue", config=Config(parameter_validation=False))

    asset_id = ctx.unique_name("sim2real-iterable-page-")
    glue.put_asset(
        AssetTypeIdentifier=_LINK_TYPE,
        Identifier=asset_id,
        Name=asset_id,
        Forms={
            _LINK_TYPE: {
                "FormTypeIdentifier": _LINK_TYPE,
                "Content": json.dumps({"uri": "https://example.com/paging"}),
            }
        },
    )
    ctx.on_cleanup(
        _teardown(lambda: glue.delete_asset(Identifier=asset_id), "EntityNotFoundException")
    )

    def page(size: int):
        return unchecked.list_iterable_forms(
            AssetIdentifier=asset_id, IterableFormName="columns", MaxResults=size
        )

    for size in (1, 1000):
        listed = page(size)
        assert listed.get("Items") == [], (
            f"MaxResults={size} on an asset with no columns listed {listed.get('Items')!r}"
        )
        assert "NextToken" not in listed, f"MaxResults={size} returned a NextToken on an empty list"

    got = _rejection(lambda: page(0))
    assert got == ("InvalidInputException", f"{_RANGE_PREFIX} greater than or equal to 1"), (
        f"MaxResults=0 answered {got!r}"
    )

    got = _rejection(lambda: page(1001))
    assert got == ("InvalidInputException", f"{_RANGE_PREFIX} less than or equal to 1000"), (
        f"MaxResults=1001 answered {got!r}"
    )

    unbounded = glue.list_iterable_forms(AssetIdentifier=asset_id, IterableFormName="columns")
    assert unbounded.get("Items") == [], (
        f"after the refused pages the unbounded list returned {unbounded.get('Items')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
