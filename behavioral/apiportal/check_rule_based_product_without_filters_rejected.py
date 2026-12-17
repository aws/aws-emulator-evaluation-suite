"""rule-based-product-without-filters-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rule-based-product-without-filters-rejected"
GROUP = "product-validation"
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


def _names_by_id(ap) -> dict:
    """productId -> displayName for every product ListProducts returns, across all pages."""
    names, token = {}, None
    while True:
        kwargs = {"maxResults": 100}
        if token:
            kwargs["nextToken"] = token
        page = ap.list_products(**kwargs)
        names.update({item["productId"]: item["displayName"] for item in page.get("items", [])})
        token = page.get("nextToken")
        if not token:
            return names


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateProduct in RULE_BASED mode with no ruleFilters is refused with BadRequestException
    and creates no product, while the same request carrying one rule filter succeeds.
    """
    ap = ctx.client("apiportal")
    refused_name = ctx.unique_name("sim2real-nofilter-")
    control_name = ctx.unique_name("sim2real-onefilter-")
    product_tags = {"sim2real": CHECK}

    # A wrongly accepted create would leave a product behind; delete it before failing.
    try:
        wrong = ap.create_product(displayName=refused_name, tags=product_tags,
                                  apiSelectionConfiguration={"apiSelectionMode": "RULE_BASED"})
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        wid = wrong["productId"]
        ctx.on_cleanup(_teardown(lambda: ap.delete_product(productId=wid),
                                 "ResourceNotFoundException"))
        raise AssertionError(f"RULE_BASED with no ruleFilters was accepted as product {wid!r}")
    assert got == ("BadRequestException",
                   "ruleFilters is required when apiSelectionMode is RULE_BASED"), (
        f"RULE_BASED with no ruleFilters answered {got!r}"
    )

    control = ap.create_product(
        displayName=control_name, tags=product_tags,
        apiSelectionConfiguration={"apiSelectionMode": "RULE_BASED",
                                   "ruleFilters": [{"key": "METHOD", "values": ["GET"]}]},
    )
    cid = control["productId"]
    ctx.on_cleanup(_teardown(lambda: ap.delete_product(productId=cid), "ResourceNotFoundException"))
    assert _ID.match(cid), f"productId {cid!r} does not match ^[a-z0-9]{{10,30}}$"
    assert re.match(rf"^arn:aws[a-z-]*:apiportal:{re.escape(ctx.region)}:{ctx.account}:products/{cid}$",
                    control["productArn"]), "the control product's ARN has an unexpected shape"

    # The control's appearance bounds the listing, so the refused name's absence is not a lag.
    deadline = time.monotonic() + 60
    while True:
        names = _names_by_id(ap)
        if names.get(cid) == control_name:
            break
        if time.monotonic() > deadline:
            raise AssertionError("the control product never appeared in ListProducts")
        time.sleep(1.5)
    leaked = sorted(pid for pid, n in names.items() if n == refused_name)
    assert leaked == [], f"the refused create left {len(leaked)} product(s) behind"

    got = _refusal(lambda: ap.update_product(
        productId=cid, apiSelectionConfiguration={"apiSelectionMode": "RULE_BASED"}))
    assert got == ("BadRequestException",
                   "ruleFilters is required when apiSelectionMode is RULE_BASED"), (
        f"UpdateProduct to RULE_BASED with no ruleFilters answered {got!r}"
    )
    kept = ap.get_product(productId=cid)["apiSelectionConfiguration"]
    assert kept.get("ruleFilters") == [{"key": "METHOD", "values": ["GET"]}], (
        f"the refused update changed the rule filters to {kept.get('ruleFilters')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
