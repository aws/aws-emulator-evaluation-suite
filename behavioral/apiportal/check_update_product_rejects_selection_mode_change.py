"""update-product-rejects-selection-mode-change."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-product-rejects-selection-mode-change"
GROUP = "validation"
SERVICES = ["apiportal"]

_PRODUCT_ID = re.compile(r"^[a-z0-9]{10,30}$")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises, quoting the response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was accepted, expected a refusal: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """The selection mode is fixed at create: an UpdateProduct switching CUSTOM to RULE_BASED is
    refused and changes nothing, while an update of the description alone is applied.
    """
    ap = ctx.client("apiportal")
    name = ctx.unique_name("sim2real-ap-mode-")
    resp = ap.create_product(
        displayName=name,
        description="before",
        tags={"sim2real": CHECK},
        apiSelectionConfiguration={"apiSelectionMode": "CUSTOM"},
    )
    pid = resp["productId"]
    ctx.on_cleanup(
        _teardown(lambda p=pid: ap.delete_product(productId=p), "ResourceNotFoundException")
    )
    assert _PRODUCT_ID.match(pid), f"CreateProduct returned productId {pid!r}"

    rule_based = {
        "apiSelectionMode": "RULE_BASED",
        "ruleFilters": [{"key": "METHOD", "values": ["GET"]}],
    }
    got = _refusal(
        lambda: ap.update_product(
            productId=pid, description="after", apiSelectionConfiguration=rule_based
        )
    )
    assert got == (
        "BadRequestException",
        "apiSelectionMode cannot be changed after the product is created",
    ), f"switching the selection mode answered {got!r}"

    unchanged = ap.get_product(productId=pid)
    assert unchanged["apiSelectionConfiguration"] == {"apiSelectionMode": "CUSTOM"}, (
        f"after the refused update the product reports {unchanged['apiSelectionConfiguration']!r}"
    )
    assert unchanged["description"] == "before", (
        f"the refused update still changed the description to {unchanged['description']!r}"
    )
    assert unchanged["updatedAt"] == resp["updatedAt"], (
        f"the refused update moved updatedAt from {resp['updatedAt']!r} to {unchanged['updatedAt']!r}"
    )

    ap.update_product(productId=pid, description="after")
    applied = ap.get_product(productId=pid)
    assert applied["description"] == "after", (
        f"the description-only update left description {applied['description']!r}"
    )
    assert applied["apiSelectionConfiguration"] == {"apiSelectionMode": "CUSTOM"}, (
        f"a description-only update changed the selection to {applied['apiSelectionConfiguration']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
