"""deleted-product-rejects-reads-and-updates."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-product-rejects-reads-and-updates"
GROUP = "lifecycle"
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


def _listed(ap, pid: str) -> bool:
    return any(
        item["productId"] == pid
        for page in ap.get_paginator("list_products").paginate()
        for item in page["items"]
    )


def _poll(cond, what: str, ctx) -> None:
    left = ctx.time_left()
    deadline = time.monotonic() + min(120.0, left - 30.0 if left is not None else 120.0)
    while not cond():
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting until {what}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Once DeleteProduct returns, GetProduct and UpdateProduct on its id answer not found and
    ListProducts no longer lists it, while the live sibling product is still read and updated.
    """
    ap = ctx.client("apiportal")
    ids = {}
    for role in ("gone", "kept"):
        resp = ap.create_product(
            displayName=ctx.unique_name(f"sim2real-ap-{role}-"),
            description="lifecycle",
            tags={"sim2real": CHECK},
        )
        pid = resp["productId"]
        ctx.on_cleanup(
            _teardown(lambda p=pid: ap.delete_product(productId=p), "ResourceNotFoundException")
        )
        assert _PRODUCT_ID.match(pid), f"CreateProduct returned productId {pid!r}"
        ids[role] = pid
    gone, kept = ids["gone"], ids["kept"]

    assert ap.get_product(productId=gone)["productId"] == gone, "GetProduct before delete failed"
    _poll(lambda: _listed(ap, gone), "ListProducts lists the product to delete", ctx)

    ap.delete_product(productId=gone)

    got = _refusal(lambda: ap.get_product(productId=gone))
    assert got == ("ResourceNotFoundException", "Product not found"), (
        f"GetProduct on the deleted product answered {got!r}"
    )
    got = _refusal(lambda: ap.update_product(productId=gone, description="revived"))
    assert got == ("ResourceNotFoundException", "Product not found"), (
        f"UpdateProduct on the deleted product answered {got!r}"
    )
    _poll(lambda: not _listed(ap, gone), "ListProducts stops listing the deleted product", ctx)

    ap.update_product(productId=kept, description="still here")
    sibling = ap.get_product(productId=kept)
    assert sibling["description"] == "still here", (
        f"the live sibling product reads description {sibling['description']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
