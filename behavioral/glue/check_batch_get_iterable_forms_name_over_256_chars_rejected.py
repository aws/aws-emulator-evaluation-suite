"""batch-get-iterable-forms-name-over-256-chars-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-iterable-forms-name-over-256-chars-rejected"
GROUP = "validation"
SERVICES = ["glue"]

_MAX_FORM_NAME = 256
_LINK = "amazon::ReferenceLink"
_ITEM = "shipment_id"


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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """BatchGetIterableForms reads the columns form of a reference-link asset, refuses a
    257-character IterableFormName on its length, and refuses the 256-character neighbour only as
    an unknown form.

    Reference: https://docs.aws.amazon.com/glue/latest/webapi/API_BatchGetIterableForms.html
    """
    glue = ctx.client("glue")
    asset = ctx.unique_name("sim2real-iterlen-")
    link = {"uri": "https://example.com/catalog/shipments.md"}

    glue.put_asset(
        AssetTypeIdentifier=_LINK,
        Identifier=asset,
        Name=asset,
        Forms={_LINK: {"FormTypeIdentifier": _LINK, "Content": json.dumps(link)}},
    )
    ctx.on_cleanup(_teardown(lambda a=asset: glue.delete_asset(Identifier=a), "EntityNotFoundException"))

    # Positive control: a supported form resolves and reports the unknown item per item.
    got = glue.batch_get_iterable_forms(
        AssetIdentifier=asset, IterableFormName="columns", ItemIdentifiers=[_ITEM]
    )
    assert got["Items"] == [], f"an asset with no columns returned items {got['Items']!r}"
    assert got["Errors"] == [{"Code": "404", "ItemIdentifier": _ITEM, "Message": "Item not found"}], (
        f"the unknown column was reported as {got['Errors']!r}"
    )

    # The legal neighbour: 256 characters clears the length bound and fails only to resolve.
    at_limit = "c" + "o" * (_MAX_FORM_NAME - 1)
    over_limit = at_limit + "o"
    assert (len(at_limit), len(over_limit)) == (_MAX_FORM_NAME, _MAX_FORM_NAME + 1), (
        f"built form names of {len(at_limit)} and {len(over_limit)} characters"
    )
    code, message = _refusal(
        lambda: glue.batch_get_iterable_forms(
            AssetIdentifier=asset, IterableFormName=at_limit, ItemIdentifiers=[_ITEM]
        )
    )
    assert code == "InvalidInputException", f"a 256-char IterableFormName gave {code!r}: {message!r}"
    expected = f"Unknown iterable form: {at_limit}. Supported: columns, fields, tags"
    assert message == expected, f"the 256-char name was refused with {message!r}, expected {expected!r}"

    # One character more is refused by the length bound itself.
    code, message = _refusal(
        lambda: glue.batch_get_iterable_forms(
            AssetIdentifier=asset, IterableFormName=over_limit, ItemIdentifiers=[_ITEM]
        )
    )
    assert code == "InvalidInputException", f"a 257-char IterableFormName gave {code!r}: {message!r}"
    expected = (
        "1 validation error detected: Value at 'iterableFormName' failed to satisfy constraint: "
        "Member must have length less than or equal to 256"
    )
    assert message == expected, f"the 257-char name was refused with {message!r}, expected {expected!r}"

    # After the length refusal, the 256-character name still reaches form resolution.
    code, message = _refusal(
        lambda: glue.batch_get_iterable_forms(
            AssetIdentifier=asset, IterableFormName=at_limit, ItemIdentifiers=[_ITEM]
        )
    )
    unknown = f"Unknown iterable form: {at_limit}. Supported: columns, fields, tags"
    assert (code, message) == ("InvalidInputException", unknown), (
        f"the 256-char name, sent again after the refusal, gave {code!r}: {message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
