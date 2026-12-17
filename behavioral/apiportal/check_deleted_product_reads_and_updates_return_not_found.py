"""deleted-product-reads-and-updates-return-not-found."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-product-reads-and-updates-return-not-found"
GROUP = "product-lifecycle"
SERVICES = ["apiportal"]

_ID = re.compile(r"^[a-z0-9]{10,30}$")


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the listed not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _listed_ids(ap) -> set:
    """Every product id the account's ListProducts returns, across all pages."""
    ids, token = set(), None
    while True:
        kwargs = {"maxResults": 100}
        if token:
            kwargs["nextToken"] = token
        page = ap.list_products(**kwargs)
        ids.update(item["productId"] for item in page.get("items", []))
        token = page.get("nextToken")
        if not token:
            return ids


def _poll(cond, what: str, budget_s: float = 60.0):
    """Poll ``cond`` until it returns truthy, raising when ``budget_s`` runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        got = cond()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s")
        time.sleep(1.5)


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Once a product is deleted, GetProduct, UpdateProduct and its sharing-policy read all
    answer ResourceNotFoundException, and ListProducts stops listing it.
    """
    ap = ctx.client("apiportal")
    name = ctx.unique_name("sim2real-del-prod-")

    made = ap.create_product(displayName=name, description="deleted product",
                             tags={"sim2real": CHECK})
    pid = made["productId"]
    ctx.on_cleanup(_teardown(lambda: ap.delete_product(productId=pid), "ResourceNotFoundException"))
    assert _ID.match(pid), f"productId {pid!r} does not match ^[a-z0-9]{{10,30}}$"
    arn_shape = rf"^arn:aws[a-z-]*:apiportal:{re.escape(ctx.region)}:{ctx.account}:products/{pid}$"
    assert re.match(arn_shape, made["productArn"]), (
        f"productArn has an unexpected shape: {made['productArn'].rsplit(':', 1)[-1]!r}"
    )

    policy = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "apiportal:GetProduct", "Resource": made["productArn"]}]})
    ap.put_product_sharing_policy(productId=pid, policyDocument=policy)

    live = ap.get_product(productId=pid)
    assert live["displayName"] == name, f"live product displayName {live['displayName']!r} != {name!r}"
    assert ap.get_product_sharing_policy(productId=pid)["productId"] == pid, (
        "the live product's sharing policy did not name the product"
    )
    _poll(lambda: pid in _listed_ids(ap), "the new product appearing in ListProducts")

    ap.delete_product(productId=pid)

    got = _refusal(lambda: ap.get_product(productId=pid))
    assert got == ("ResourceNotFoundException", "Product not found"), (
        f"GetProduct on the deleted product answered {got!r}"
    )
    got = _refusal(lambda: ap.update_product(productId=pid, description="after delete"))
    assert got == ("ResourceNotFoundException", "Product not found"), (
        f"UpdateProduct on the deleted product answered {got!r}"
    )
    got = _refusal(lambda: ap.get_product_sharing_policy(productId=pid))
    assert got == ("ResourceNotFoundException", "Product not found"), (
        f"GetProductSharingPolicy on the deleted product answered {got!r}"
    )
    _poll(lambda: pid not in _listed_ids(ap), "the deleted product leaving ListProducts")
    got = _refusal(lambda: ap.delete_product(productId=pid))
    assert got == ("ResourceNotFoundException", "Product not found"), (
        f"a second DeleteProduct answered {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
