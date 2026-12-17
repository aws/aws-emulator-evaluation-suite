"""rule-based-product-create-members-read-back."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rule-based-product-create-members-read-back"
GROUP = "product-representation"
SERVICES = ["apiportal"]

_ID = re.compile(r"^[a-z0-9]{10,30}$")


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


def _until_active(ap, pid: str, budget_s: float = 90.0) -> dict:
    """GetProduct once the product reaches ACTIVE; raises when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        got = ap.get_product(productId=pid)
        if got.get("status") == "ACTIVE":
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"product status stayed {got.get('status')!r} for {budget_s:.0f}s")
        time.sleep(2)


def _listed(ap, pid: str) -> dict | None:
    """The ListProducts item for ``pid``, read across every page, or None."""
    token = None
    while True:
        kwargs = {"maxResults": 100}
        if token:
            kwargs["nextToken"] = token
        page = ap.list_products(**kwargs)
        for item in page.get("items", []):
            if item["productId"] == pid:
                return item
        token = page.get("nextToken")
        if not token:
            return None


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A rule-based product reads back through GetProduct with the display name, description,
    tags and every rule filter it was created with, and its tags through ListTagsForResource.
    """
    ap = ctx.client("apiportal")
    name = ctx.unique_name("sim2real-rule-prod-")
    description = f"Endpoints served for {name}"
    product_tags = {"sim2real": CHECK, "team": "payments", "tier": "gold"}
    selection = {
        "apiSelectionMode": "RULE_BASED",
        "ruleFilters": [
            {"key": "HOST", "values": ["orders.example.com", "billing.example.com"]},
            {"key": "METHOD", "values": ["GET", "POST"]},
            {"key": "PORT", "values": ["443"]},
        ],
    }

    made = ap.create_product(displayName=name, description=description, tags=product_tags,
                             apiSelectionConfiguration=selection)
    pid = made["productId"]
    ctx.on_cleanup(_teardown(lambda: ap.delete_product(productId=pid), "ResourceNotFoundException"))
    assert _ID.match(pid), f"productId {pid!r} does not match ^[a-z0-9]{{10,30}}$"
    arn_shape = rf"^arn:aws[a-z-]*:apiportal:{re.escape(ctx.region)}:{ctx.account}:products/{pid}$"
    assert re.match(arn_shape, made["productArn"]), (
        f"productArn has an unexpected shape: {made['productArn'].rsplit(':', 1)[-1]!r}"
    )

    got = _until_active(ap, pid)
    assert got["productId"] == pid, f"GetProduct returned productId {got['productId']!r}"
    assert got["productArn"] == made["productArn"], "GetProduct returned a different productArn"
    assert got["displayName"] == name, f"displayName read back as {got['displayName']!r}"
    assert got["description"] == description, f"description read back as {got['description']!r}"
    assert got.get("tags") == product_tags, f"GetProduct tags read back as {got.get('tags')!r}"
    sel = got.get("apiSelectionConfiguration")
    assert sel is not None, "GetProduct returned no apiSelectionConfiguration"
    assert sel["apiSelectionMode"] == "RULE_BASED", f"mode read back as {sel['apiSelectionMode']!r}"
    filters = {f["key"]: sorted(f["values"]) for f in sel.get("ruleFilters", [])}
    expected = {f["key"]: sorted(f["values"]) for f in selection["ruleFilters"]}
    assert filters == expected, f"ruleFilters read back as {filters!r}, expected {expected!r}"

    listed_tags = ap.list_tags_for_resource(resourceArn=made["productArn"])["tags"]
    assert listed_tags == product_tags, f"ListTagsForResource returned {listed_tags!r}"

    deadline = time.monotonic() + 60
    while True:
        item = _listed(ap, pid)
        if item is not None:
            break
        if time.monotonic() > deadline:
            raise AssertionError("the product never appeared in ListProducts")
        time.sleep(1.5)
    assert item["displayName"] == name, f"ListProducts names the product {item['displayName']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
