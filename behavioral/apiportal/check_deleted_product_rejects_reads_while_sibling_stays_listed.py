"""deleted-product-rejects-reads-while-sibling-stays-listed."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-product-rejects-reads-while-sibling-stays-listed"
GROUP = "products"
SERVICES = ["apiportal"]

_ID = re.compile(r"^[a-z0-9]{10,30}$")


def _left(ctx, default_s: float) -> float:
    """The check's time left in seconds, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _refusal(call):
    """(code, message) of the ClientError ``call()`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop_product(portal, product_id):
    """Delete a product; only its own not-found answer counts as already gone."""

    def undo() -> None:
        try:
            portal.delete_product(productId=product_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _own_listing(portal):
    """Every product the caller owns, keyed by id, and the number of pages read at one per page."""
    found = {}
    pages = 0
    for page in portal.get_paginator("list_products").paginate(
        resourceOwner="SELF", PaginationConfig={"PageSize": 1}
    ):
        pages += 1
        assert len(page["items"]) <= 1, (
            f"ListProducts with maxResults 1 returned {len(page['items'])} items on one page"
        )
        for item in page["items"]:
            found[item["productId"]] = item
    return found, pages


def _listing_until(ctx, portal, holds, what):
    """Re-read the caller's products until ``holds(listing)``; raise naming ``what``."""
    deadline = time.monotonic() + max(30.0, min(120.0, _left(ctx, 300.0) - 60.0))
    while True:
        listing, pages = _own_listing(portal)
        if holds(listing):
            return listing, pages
        if time.monotonic() > deadline:
            raise AssertionError(f"ListProducts never showed {what}; saw {len(listing)} product(s)")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Deleting one of two CUSTOM products makes its id refused on read, update and delete and
    drops it from the owner's paginated listing, while the sibling stays readable and listed.
    """
    portal = ctx.client("apiportal")
    caller = ctx.client("sts").get_caller_identity()["Account"]

    made = {}
    for role in ("doomed", "kept"):
        name = ctx.unique_name(f"sim2real-behav-apiportal-{role}-")
        created = portal.create_product(
            displayName=name,
            description=f"Catalogue entry for the {role} storefront APIs",
            tags={"sim2real": CHECK},
            apiSelectionConfiguration={"apiSelectionMode": "CUSTOM"},
        )
        product_id = created["productId"]
        ctx.on_cleanup(_drop_product(portal, product_id))
        assert _ID.match(product_id), f"productId {product_id!r} breaks the documented pattern"
        assert created["status"] == "ACTIVE", (
            f"a CUSTOM product was created in status {created.get('status')!r}, expected 'ACTIVE'"
        )
        made[role] = (product_id, name)

    doomed_id, doomed_name = made["doomed"]
    kept_id, kept_name = made["kept"]
    assert doomed_id != kept_id, "two creates returned the same productId"

    for product_id, name in made.values():
        got = portal.get_product(productId=product_id)
        assert got["displayName"] == name, f"GetProduct returned name {got['displayName']!r}"
        arn = got["productArn"]
        assert arn.endswith(f":{caller}:products/{product_id}"), (
            f"productArn has shape {re.sub(r'[0-9]{12}', '<acct>', arn)!r}, not ...:products/<id>"
        )

    listing, pages = _listing_until(
        ctx, portal, lambda seen: doomed_id in seen and kept_id in seen, "both new products"
    )
    assert pages >= 2, f"two listed products at maxResults 1 came back on {pages} page(s)"
    assert listing[kept_id]["displayName"] == kept_name, (
        f"listed name {listing[kept_id]['displayName']!r} differs from {kept_name!r}"
    )

    portal.delete_product(productId=doomed_id)

    got = _refusal(lambda: portal.get_product(productId=doomed_id))
    assert got == ("ResourceNotFoundException", "Product not found"), (
        f"GetProduct on the deleted id answered {got!r}"
    )
    got = _refusal(
        lambda: portal.update_product(productId=doomed_id, description="Revised after removal")
    )
    assert got == ("ResourceNotFoundException", "Product not found"), (
        f"UpdateProduct on the deleted id answered {got!r}"
    )
    got = _refusal(lambda: portal.delete_product(productId=doomed_id))
    assert got == ("ResourceNotFoundException", "Product not found"), (
        f"a second DeleteProduct answered {got!r}"
    )

    _listing_until(
        ctx,
        portal,
        lambda seen: doomed_id not in seen and kept_id in seen,
        "the deleted product gone with its sibling still present",
    )
    survivor = portal.get_product(productId=kept_id)
    assert survivor["displayName"] == kept_name and survivor["status"] == "ACTIVE", (
        f"the sibling read back as {survivor['displayName']!r} in {survivor.get('status')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
