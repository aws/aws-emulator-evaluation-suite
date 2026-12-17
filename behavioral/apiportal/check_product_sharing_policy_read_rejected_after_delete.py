"""product-sharing-policy-read-rejected-after-delete."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "product-sharing-policy-read-rejected-after-delete"
GROUP = "product-sharing"
SERVICES = ["apiportal"]

_GONE = "ResourceNotFoundException"


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _as_list(value):
    return sorted(value) if isinstance(value, list) else [value]


def _grant(document: str) -> list:
    """Each statement as (effect, principals, actions, resources), order-insensitive in its lists."""
    out = []
    for st in json.loads(document)["Statement"]:
        principals = {k: _as_list(v) for k, v in st["Principal"].items()}
        out.append((st["Effect"], principals, _as_list(st["Action"]), _as_list(st["Resource"])))
    return out


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A product's sharing policy reads back as put, a malformed policy is refused without changing
    it, and once deleted the read is refused until a new put; page edits show in get and list.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/apiportal-products-share.html
    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/apiportal-products-pages.html
    """
    ap = ctx.client("apiportal")
    owner = ctx.client("sts").get_caller_identity()["Account"]

    product = ap.create_product(
        displayName=ctx.unique_name("sim2real-shared-catalog-"),
        description="Catalog whose sharing grant names only its own account",
        tags={"sim2real": CHECK},
    )
    pid = product["productId"]
    ctx.on_cleanup(_teardown(lambda p=pid: ap.delete_product(productId=p), _GONE))
    product_arn = product["productArn"]
    assert product_arn.endswith(f":products/{pid}"), (
        f"product ARN does not end with the product id CreateProduct returned: {product_arn!r}"
    )

    api_pages = ap.list_product_api_pages(productId=pid)["items"]
    assert api_pages == [], f"a product given no API page lists API pages: {api_pages!r}"

    page = ap.create_product_page(
        productId=pid, displayContent={"title": "Quick start", "body": "# Calling\nFirst draft."}
    )
    pgid = page["productPageId"]
    ctx.on_cleanup(
        _teardown(lambda p=pid, g=pgid: ap.delete_product_page(productId=p, productPageId=g), _GONE)
    )
    revised = {"title": "Quick start, revised", "body": "# Calling\nSecond draft with an example."}
    updated = ap.update_product_page(productId=pid, productPageId=pgid, displayContent=revised)
    assert updated["productPageId"] == pgid, "UpdateProductPage answered with another page id"
    assert updated["productPageArn"] == page["productPageArn"], (
        "UpdateProductPage answered with a page ARN other than the one CreateProductPage returned"
    )
    assert updated["displayContent"] == revised, (
        f"UpdateProductPage echoed {updated['displayContent']!r}, expected {revised!r}"
    )
    stored = ap.get_product_page(productId=pid, productPageId=pgid)["displayContent"]
    assert stored == revised, f"GetProductPage after the update returned {stored!r}"
    titles = {i["productPageId"]: i["pageTitle"] for i in ap.list_product_pages(productId=pid)["items"]}
    assert titles == {pgid: revised["title"]}, (
        f"ListProductPages titles after the update were {sorted(titles.values())!r}"
    )

    # A product that was never given a sharing policy has none to read.
    got = _refusal(lambda: ap.get_product_sharing_policy(productId=pid))
    assert got == (_GONE, "Sharing policy does not exist"), f"read before any put gave {got!r}"

    policy = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{owner}:root"},
            "Action": ["apiportal:GetProduct", "apiportal:ListProductPages"],
            "Resource": product_arn,
        }],
    })
    expected = _grant(policy)
    ap.put_product_sharing_policy(productId=pid, policyDocument=policy)
    ctx.on_cleanup(
        _teardown(lambda p=pid: ap.delete_product_sharing_policy(productId=p), _GONE)
    )
    read = ap.get_product_sharing_policy(productId=pid)
    assert read["productId"] == pid, "GetProductSharingPolicy answered for another product id"
    assert _grant(read["policyDocument"]) == expected, (
        f"stored grant {_grant(read['policyDocument'])!r} differs from the one put"
    )

    got = _refusal(lambda: ap.put_product_sharing_policy(productId=pid, policyDocument="{not json"))
    assert got == ("BadRequestException", "Sharing policy is invalid"), (
        f"a malformed policy document gave {got!r}"
    )
    kept = _grant(ap.get_product_sharing_policy(productId=pid)["policyDocument"])
    assert kept == expected, f"the refused put changed the stored grant to {kept!r}"

    ap.delete_product_sharing_policy(productId=pid)
    got = _refusal(lambda: ap.get_product_sharing_policy(productId=pid))
    assert got == (_GONE, "Sharing policy does not exist"), f"read after delete gave {got!r}"

    # The same put, sent again, makes the policy readable once more.
    ap.put_product_sharing_policy(productId=pid, policyDocument=policy)
    restored = _grant(ap.get_product_sharing_policy(productId=pid)["policyDocument"])
    assert restored == expected, f"the policy put after the delete reads back as {restored!r}"

    ap.delete_product_page(productId=pid, productPageId=pgid)
    got = _refusal(lambda: ap.get_product_page(productId=pid, productPageId=pgid))
    assert got == (_GONE, "ProductPage not found"), f"reading the deleted page gave {got!r}"
    got = _refusal(
        lambda: ap.update_product_page(productId=pid, productPageId=pgid, displayContent=revised)
    )
    assert got == (_GONE, "ProductPage not found"), f"updating the deleted page gave {got!r}"
    left = ap.list_product_pages(productId=pid)["items"]
    assert left == [], f"ListProductPages still lists {len(left)} page(s) after the delete"

    # Deleting the product takes its sharing policy and its API page listing with it.
    ap.delete_product(productId=pid)
    got = _refusal(lambda: ap.get_product_sharing_policy(productId=pid))
    assert got == (_GONE, "Product not found"), f"policy read on the deleted product gave {got!r}"
    got = _refusal(lambda: ap.list_product_api_pages(productId=pid))
    assert got == (_GONE, "Product not found"), f"API page list on the deleted product gave {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
