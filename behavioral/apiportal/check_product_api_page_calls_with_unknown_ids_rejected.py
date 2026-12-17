"""product-api-page-calls-with-unknown-ids-rejected."""
from __future__ import annotations

import hashlib
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "product-api-page-calls-with-unknown-ids-rejected"
GROUP = "api-pages"
SERVICES = ["apiportal"]


def _left(ctx, default_s: float) -> float:
    """The check's time left in seconds, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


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
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _unused_id(seed: str, salt: str, length: int) -> str:
    """A well-formed id of ``length`` lowercase hex characters that no resource was given."""
    return hashlib.sha256(f"{salt}:{seed}".encode()).hexdigest()[:length]


def _delete_product(api, product_id: str, budget_s: float) -> None:
    """Delete the product, then read until it is gone."""
    api.delete_product(productId=product_id)
    deadline = time.monotonic() + budget_s
    while True:
        try:
            api.get_product(productId=product_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"product still readable {budget_s:.0f}s after its delete")
        time.sleep(2)


def _api_page_ids(api, product_id: str) -> list:
    ids, token = [], None
    while True:
        kw = {"productId": product_id}
        if token:
            kw["nextToken"] = token
        resp = api.list_product_api_pages(**kw)
        ids.extend(p["productApiPageId"] for p in resp["items"])
        token = resp.get("nextToken")
        if not token:
            return ids


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """On an owned product, an unknown Managed API or page id is refused as not found, the
    refused create adds no API page, and deleting a page that never existed answers success.
    """
    api = ctx.client("apiportal")
    name = ctx.unique_name("apipage-")
    created = api.create_product(
        displayName=name,
        description="product holding no API pages",
        apiSelectionConfiguration={"apiSelectionMode": "CUSTOM"},
        tags={"check": CHECK},
    )
    product_id = created["productId"]
    ctx.on_cleanup(
        _teardown(
            lambda pid=product_id: _delete_product(
                api, pid, max(30.0, min(120.0, _left(ctx, 300.0) / 2))
            ),
            "ResourceNotFoundException",
        )
    )
    # The unknown ids below copy this observed form, so a not-found answer is not a format refusal.
    assert re.fullmatch(r"[a-z0-9]{10,30}", product_id), f"productId has the form {product_id!r}"

    # Positive control: the product exists, is readable and lists its (empty) API pages.
    product = api.get_product(productId=product_id)
    assert product["status"] in ("ACTIVE", "IN_PROGRESS", "FAILED"), (
        f"a product reported the undocumented status {product['status']!r}"
    )
    assert product["displayName"] == name, f"product read back as {product['displayName']!r}"
    before = _api_page_ids(api, product_id)
    assert before == [], f"a new product already listed API pages {before!r}"

    managed_id = _unused_id(name, "managed-api", len(product_id))
    page_id = _unused_id(name, "api-page", len(product_id))

    got = _refusal(
        lambda: api.create_product_api_page(productId=product_id, managedApiId=managed_id)
    )
    assert got == ("ResourceNotFoundException", "Managed API not found"), (
        f"an API page for an unknown Managed API on an owned product answered {got!r}"
    )

    # The product, not the Managed API, is what is missing here: the message says which.
    missing_product = _unused_id(name, "product", len(product_id))
    got = _refusal(
        lambda: api.create_product_api_page(productId=missing_product, managedApiId=managed_id)
    )
    assert got == ("ResourceNotFoundException", "Product not found"), (
        f"an API page on an unknown product answered {got!r}"
    )

    got = _refusal(lambda: api.get_product_api_page(productId=product_id, productApiPageId=page_id))
    assert got == ("ResourceNotFoundException", "ProductApiPage not found"), (
        f"reading an API page that was never created answered {got!r}"
    )

    status = api.delete_product_api_page(productId=product_id, productApiPageId=page_id)[
        "ResponseMetadata"
    ]["HTTPStatusCode"]
    assert status == 204, f"deleting an API page that never existed answered HTTP {status!r}"

    after = _api_page_ids(api, product_id)
    assert after == [], f"the refused create or the delete left API pages {after!r}"
    got = _refusal(lambda: api.get_product_api_page(productId=product_id, productApiPageId=page_id))
    assert got == ("ResourceNotFoundException", "ProductApiPage not found"), (
        f"after the delete, the never-created API page answered {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
