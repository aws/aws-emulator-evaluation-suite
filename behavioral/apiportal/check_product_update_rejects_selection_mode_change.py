"""product-update-rejects-selection-mode-change."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'product-update-rejects-selection-mode-change'
GROUP = 'products'
SERVICES = ['apiportal']

# The documented shape of a product or portal identifier.
_ID_SHAPE = re.compile(r"^[a-z0-9]{10,30}$")

# A well-formed Managed API id that this check never created.
_ABSENT_API_ID = "nosuchmanagedapi0"

_PALETTE = {
    "backgroundColor": "#fafafa",
    "navigationColor": "#1d2b3a",
    "headerColor": "#26394d",
    "textColor": "#111111",
    "accentColor": "#2a6fdb",
    "errorValidationColor": "#c0392b",
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only when the resource is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _product_api_ids(ap, product_id: str) -> list[str]:
    """Every Managed API id ListManagedApis reports for one product, across pages."""
    ids: list[str] = []
    kwargs = {"productId": product_id}
    for _ in range(20):
        page = ap.list_managed_apis(**kwargs)
        ids.extend(item["managedApiId"] for item in page["items"])
        token = page.get("nextToken")
        if not token:
            return ids
        kwargs["nextToken"] = token
    raise AssertionError(f"ListManagedApis for the product never ended after 20 pages: {ids!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CUSTOM product keeps its selection mode: switching it to RULE_BASED is refused while partial
    product and portal updates change only the supplied fields, and its API membership stays empty.
    """
    ap = ctx.client("apiportal")
    product_name = ctx.unique_name("sim2real-catalog-")

    created = ap.create_product(
        displayName=product_name,
        description="Order lookup endpoints",
        apiSelectionConfiguration={"apiSelectionMode": "CUSTOM"},
        tags={"sim2real": CHECK},
    )
    product_id = created["productId"]
    ctx.on_cleanup(_teardown(lambda pid=product_id: ap.delete_product(productId=pid),
                             "ResourceNotFoundException"))
    assert _ID_SHAPE.match(product_id), f"CreateProduct returned an id of the wrong shape: {product_id!r}"
    product_arn = created["productArn"]
    arn_shape = rf"^arn:aws[a-z-]*:apiportal:{re.escape(ctx.region)}:{ctx.account}:products/{product_id}$"
    assert re.match(arn_shape, product_arn), f"CreateProduct returned an ARN of the wrong shape: {product_arn!r}"

    # The legal neighbour: a description-only update that keeps the CUSTOM mode.
    updated = ap.update_product(
        productId=product_id,
        description="Order lookup and refund endpoints",
        apiSelectionConfiguration={"apiSelectionMode": "CUSTOM"},
    )
    echoed = (updated["productId"], updated["displayName"], updated["description"],
              updated["apiSelectionConfiguration"]["apiSelectionMode"])
    assert echoed == (product_id, product_name, "Order lookup and refund endpoints", "CUSTOM"), (
        f"UpdateProduct echoed (id-matches, name, description, mode) = "
        f"{(echoed[0] == product_id,) + echoed[1:]!r}; the unsupplied name must stay {product_name!r}"
    )

    got = _refusal(lambda: ap.update_product(
        productId=product_id,
        displayName="Renamed by a refused request",
        apiSelectionConfiguration={
            "apiSelectionMode": "RULE_BASED",
            "ruleFilters": [{"key": "METHOD", "values": ["GET"]}],
        },
    ))
    assert got == ("BadRequestException",
                   "apiSelectionMode cannot be changed after the product is created"), (
        f"switching a CUSTOM product to RULE_BASED returned {got!r}"
    )

    product = ap.get_product(productId=product_id)
    state = (product["displayName"], product["description"],
             product["apiSelectionConfiguration"]["apiSelectionMode"], product["status"])
    assert state == (product_name, "Order lookup and refund endpoints", "CUSTOM", "ACTIVE"), (
        f"GetProduct after the refused switch read (name, description, mode, status) = {state!r}"
    )
    assert product["productArn"] == product_arn, "GetProduct returned a different ARN than CreateProduct"

    content = {
        "displayName": "Partner documentation",
        "description": "Reference pages for partner teams",
        "theme": {"customColors": _PALETTE},
    }
    authorization = {"authorizationConfig": {"none": {}}, "fineGrainedAccessControl": "DISABLED"}
    portal = ap.create_portal(
        portalContent=content,
        endpointConfiguration={"none": {}},
        authorization=authorization,
        tags={"sim2real": CHECK},
    )
    portal_id = portal["portalId"]
    ctx.on_cleanup(_teardown(lambda poid=portal_id: ap.delete_portal(portalId=poid),
                             "ResourceNotFoundException"))
    assert _ID_SHAPE.match(portal_id), f"CreatePortal returned an id of the wrong shape: {portal_id!r}"
    assert portal["includedProductArns"] == [], (
        f"a portal created without products lists {len(portal['includedProductArns'])} product(s)"
    )

    # Only includedProductArns is supplied, so content and authorization must stay as created.
    changed = ap.update_portal(portalId=portal_id, includedProductArns=[product_arn])
    for label, view in (("UpdatePortal", changed), ("GetPortal", ap.get_portal(portalId=portal_id))):
        assert view["portalId"] == portal_id, f"{label} answered for a different portal"
        assert view["includedProductArns"] == [product_arn], (
            f"{label} lists {len(view['includedProductArns'])} product(s), expected only the check's product"
        )
        assert view["portalContent"]["displayName"] == content["displayName"], (
            f"{label} changed the unsupplied display name to {view['portalContent']['displayName']!r}"
        )
        assert view["portalContent"]["description"] == content["description"], (
            f"{label} changed the unsupplied description to {view['portalContent'].get('description')!r}"
        )
        assert view["portalContent"]["theme"]["customColors"] == _PALETTE, (
            f"{label} changed the unsupplied colors to {view['portalContent']['theme']['customColors']!r}"
        )
        assert view["authorization"] == authorization, (
            f"{label} changed the unsupplied authorization to {view['authorization']!r}"
        )

    assert _product_api_ids(ap, product_id) == [], "a new CUSTOM product already lists Managed APIs"

    associated = ap.associate_managed_apis(productId=product_id, managedApiIds=[_ABSENT_API_ID])
    expected_failure = [{
        "managedApiId": _ABSENT_API_ID,
        "errorCode": "MANAGED_API_NOT_FOUND",
        "errorMessage": (f"No Managed API with ID {_ABSENT_API_ID} was found for this account. "
                         "Please provide the correct Managed API ID and retry."),
    }]
    assert associated["failedItems"] == expected_failure, (
        f"associating an id that was never created reported {associated['failedItems']!r}"
    )

    # Disassociating an id the product does not hold is a documented no-op, not a failed item.
    released = ap.disassociate_managed_apis(productId=product_id, managedApiIds=[_ABSENT_API_ID])
    assert released["failedItems"] == [], (
        f"disassociating an unmapped id reported failed items {released['failedItems']!r}"
    )
    members = _product_api_ids(ap, product_id)
    assert members == [], f"the product lists {len(members)} Managed API(s) after a failed association"

    ap.delete_portal(portalId=portal_id)
    ap.delete_product(productId=product_id)
    gone = _refusal(lambda: ap.get_product(productId=product_id))
    assert gone == ("ResourceNotFoundException", "Product not found"), (
        f"GetProduct on the deleted product returned {gone!r}"
    )
    dead = _refusal(lambda: ap.update_product(productId=product_id, description="after delete"))
    assert dead == ("ResourceNotFoundException", "Product not found"), (
        f"UpdateProduct on the deleted product returned {dead!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
