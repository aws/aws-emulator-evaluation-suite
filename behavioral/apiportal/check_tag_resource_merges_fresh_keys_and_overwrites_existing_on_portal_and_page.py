"""tag-resource-merges-fresh-keys-and-overwrites-existing-on-portal-and-page."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resource-merges-fresh-keys-and-overwrites-existing-on-portal-and-page"
GROUP = "tagging"
SERVICES = ["apiportal"]

_PALETTE = {
    "backgroundColor": "#FAFAFA",
    "navigationColor": "#1B2A3A",
    "headerColor": "#1B2A3A",
    "textColor": "#111111",
    "accentColor": "#0073BB",
    "errorValidationColor": "#B00020",
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _settle(ctx, read, want: dict) -> dict:
    """Poll ``read()`` until it returns ``want``; a tag write may reach readers late."""
    left = ctx.time_left()
    left = 120.0 if left is None else left
    deadline = time.monotonic() + max(5.0, min(60.0, left - 60.0))
    while True:
        got = read()
        if got == want or time.monotonic() > deadline:
            return got
        time.sleep(1.0)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """TagResource adds fresh keys beside a resource's existing tags and replaces the value of a key
    it already holds, on a portal and on a product page alike, as both tag listing and Get show.
    """
    ap = ctx.client("apiportal")
    region, account = re.escape(ctx.region), re.escape(ctx.account)

    product = ap.create_product(
        displayName=ctx.unique_name("sim2real-tagmerge-prod-"),
        description="sim2real product holding one page",
        apiSelectionConfiguration={"apiSelectionMode": "CUSTOM"},
        tags={"sim2real": "tag-merge"},
    )
    product_id = product["productId"]
    ctx.on_cleanup(_teardown(lambda p=product_id: ap.delete_product(productId=p),
                             "ResourceNotFoundException"))
    assert re.fullmatch(r"[a-z0-9]{10,30}", product_id), f"productId shape: {product_id!r}"

    page = ap.create_product_page(
        productId=product_id,
        displayContent={"title": "Release notes", "body": "## v1\n\nFirst release."},
        tags={"sim2real": "tag-merge", "owner": "docs-team"},
    )
    page_id = page["productPageId"]
    ctx.on_cleanup(_teardown(
        lambda p=product_id, g=page_id: ap.delete_product_page(productId=p, productPageId=g),
        "ResourceNotFoundException"))
    page_arn = page["productPageArn"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:apiportal:{region}:{account}:products/{product_id}/productpages/{page_id}",
        page_arn,
    ), f"productPageArn has an unexpected form: {page_arn!r}"

    portal = ap.create_portal(
        portalContent={"displayName": ctx.unique_name("sim2real-tagmerge-portal-"),
                       "theme": {"customColors": dict(_PALETTE)}},
        endpointConfiguration={"none": {}},
        authorization={"authorizationConfig": {"none": {}}, "fineGrainedAccessControl": "DISABLED"},
        tags={"sim2real": "tag-merge", "owner": "docs-team"},
    )
    portal_id = portal["portalId"]
    ctx.on_cleanup(_teardown(lambda p=portal_id: ap.delete_portal(portalId=p),
                             "ResourceNotFoundException"))
    portal_arn = portal["portalArn"]
    assert re.fullmatch(rf"arn:aws[a-z-]*:apiportal:{region}:{account}:portals/{portal_id}",
                        portal_arn), f"portalArn has an unexpected form: {portal_arn!r}"

    merged = {"sim2real": "tag-merge", "owner": "platform-team", "cost-center": "cc-4411",
              "tier": "gold"}
    readers = {
        "portal": (portal_arn, lambda: ap.get_portal(portalId=portal_id).get("tags", {})),
        "product page": (page_arn, lambda: ap.get_product_page(
            productId=product_id, productPageId=page_id).get("tags", {})),
    }
    for what, (arn, get_tags) in readers.items():
        ap.tag_resource(resourceArn=arn,
                        tags={"owner": "platform-team", "cost-center": "cc-4411", "tier": "gold"})
        listed = _settle(ctx, lambda a=arn: ap.list_tags_for_resource(resourceArn=a)["tags"],
                         merged)
        assert listed == merged, (
            f"{what}: ListTagsForResource after TagResource returned {listed!r}, expected the "
            f"create-time key kept, 'owner' replaced and two fresh keys added: {merged!r}"
        )
        shown = _settle(ctx, get_tags, merged)
        assert shown == merged, f"{what}: its Get read shows tags {shown!r}, expected {merged!r}"

    own = {"sim2real": "tag-merge"}
    product_tags = _settle(
        ctx, lambda a=product["productArn"]: ap.list_tags_for_resource(resourceArn=a)["tags"],
        own)
    assert product_tags == own, (
        f"tagging the product's page changed the product's own tags to {product_tags!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
