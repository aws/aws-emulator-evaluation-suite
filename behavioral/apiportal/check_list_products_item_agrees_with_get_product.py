"""list-products-item-agrees-with-get-product."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-products-item-agrees-with-get-product"
GROUP = "relation"
SERVICES = ["apiportal"]

_PRODUCT_ID = re.compile(r"^[a-z0-9]{10,30}$")
_SHARED = (
    "apiSelectionConfiguration",
    "description",
    "displayName",
    "failureReason",
    "productArn",
    "productId",
    "status",
    "updatedAt",
)


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _listed(ap, pid: str):
    """The ListProducts item for ``pid`` across every page, or None."""
    for page in ap.get_paginator("list_products").paginate():
        for item in page["items"]:
            if item["productId"] == pid:
                return item
    return None


def _view(record: dict) -> dict:
    return {k: record.get(k) for k in _SHARED}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """After an update, the ListProducts item and GetProduct agree on every summary field,
    and both carry the updated description and display name rather than the created ones.
    """
    ap = ctx.client("apiportal")
    name = ctx.unique_name("sim2real-ap-rel-")
    created = ap.create_product(
        displayName=name,
        description="first description",
        tags={"sim2real": CHECK},
        apiSelectionConfiguration={"apiSelectionMode": "CUSTOM"},
    )
    pid = created["productId"]
    ctx.on_cleanup(
        _teardown(lambda p=pid: ap.delete_product(productId=p), "ResourceNotFoundException")
    )
    assert _PRODUCT_ID.match(pid), f"CreateProduct returned productId {pid!r}"
    assert re.match(
        rf"^arn:aws[a-z-]*:apiportal:{ctx.region}:{ctx.account}:products/{pid}$",
        created["productArn"],
    ), f"CreateProduct returned productArn {created['productArn']!r}"

    renamed = f"{name}-renamed"
    updated = ap.update_product(productId=pid, displayName=renamed, description="second description")
    assert updated["description"] == "second description", (
        f"UpdateProduct answered description {updated.get('description')!r}"
    )

    left = ctx.time_left()
    deadline = time.monotonic() + min(120.0, left - 30.0 if left is not None else 120.0)
    while True:
        got = ap.get_product(productId=pid)
        item = _listed(ap, pid)
        settled = got["description"] == "second description"
        if settled and item is not None and _view(item) == _view(got):
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"ListProducts item {_view(item) if item else None!r} never agreed with "
                f"GetProduct {_view(got)!r}"
            )
        time.sleep(2)

    assert got["displayName"] == renamed, f"GetProduct displayName is {got['displayName']!r}"
    assert got["description"] == "second description", (
        f"GetProduct description is {got['description']!r}"
    )
    assert got["updatedAt"] > created["updatedAt"], (
        f"GetProduct updatedAt {got['updatedAt']!r} did not advance past the create's "
        f"{created['updatedAt']!r}"
    )
    assert got["apiSelectionConfiguration"] == {"apiSelectionMode": "CUSTOM"}, (
        f"GetProduct apiSelectionConfiguration is {got['apiSelectionConfiguration']!r}"
    )
    assert got.get("status") == "ACTIVE" and "failureReason" not in got, (
        f"a CUSTOM product reported status {got.get('status')!r}, "
        f"failureReason {got.get('failureReason')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
