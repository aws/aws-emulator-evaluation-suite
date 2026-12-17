"""portal-with-unknown-product-arn-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'portal-with-unknown-product-arn-rejected'
GROUP = 'validation'
SERVICES = ['apiportal']

_THEME = {
    "customColors": {
        "backgroundColor": "#FFFFFF",
        "navigationColor": "#263238",
        "headerColor": "#263238",
        "textColor": "#212121",
        "accentColor": "#00897B",
        "errorValidationColor": "#D32F2F",
    }
}
_AUTH = {"authorizationConfig": {"none": {}}, "fineGrainedAccessControl": "DISABLED"}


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


def _portal_ids_named(ap, name: str) -> list[str]:
    """Ids of every listed portal whose display name is ``name``, across all pages."""
    found: list[str] = []
    token = None
    for _ in range(50):
        kwargs = {"maxResults": 100}
        if token:
            kwargs["nextToken"] = token
        resp = ap.list_portals(**kwargs)
        found += [
            p["portalId"] for p in resp.get("items", [])
            if p["portalContent"]["displayName"] == name
        ]
        token = resp.get("nextToken")
        if not token:
            return found
    raise AssertionError("ListPortals still returned a nextToken after 50 pages")


def _create(ap, name: str, product_arns: list[str]) -> dict:
    return ap.create_portal(
        portalContent={"displayName": name, "theme": _THEME},
        endpointConfiguration={"none": {}},
        authorization=_AUTH,
        includedProductArns=product_arns,
        tags={"sim2real": CHECK},
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreatePortal accepts a product the caller owns and refuses one that was never created,
    leaving no portal behind for the refused request.
    """
    ap = ctx.client("apiportal")
    product = ap.create_product(
        displayName=ctx.unique_name("sim2real-behav-product-"), tags={"sim2real": CHECK}
    )
    pid = product["productId"]
    ctx.on_cleanup(_teardown(lambda p=pid: ap.delete_product(productId=p), "ResourceNotFoundException"))
    product_arn = product["productArn"]

    control_name = ctx.unique_name("sim2real-behav-portal-ok-")
    control = _create(ap, control_name, [product_arn])
    cid = control["portalId"]
    ctx.on_cleanup(_teardown(lambda p=cid: ap.delete_portal(portalId=p), "ResourceNotFoundException"))
    read = ap.get_portal(portalId=cid)
    assert read["includedProductArns"] == [product_arn], (
        f"the control portal includes {len(read['includedProductArns'])} product(s), "
        "expected exactly the one it was created with"
    )

    missing_id = ctx.unique_name("sim2realnone").replace("-", "")[:24]
    missing_arn = product_arn.rsplit("/", 1)[0] + "/" + missing_id
    refused_name = ctx.unique_name("sim2real-behav-portal-bad-")
    try:
        leaked = _create(ap, refused_name, [missing_arn])
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        lid = leaked["portalId"]
        ctx.on_cleanup(
            _teardown(lambda p=lid: ap.delete_portal(portalId=p), "ResourceNotFoundException")
        )
        raise AssertionError("CreatePortal accepted a product ARN that was never created")
    assert got == ("BadRequestException", "Product not found"), (
        f"CreatePortal naming a never-created product answered {got!r}"
    )

    # The listing may show a new portal late; wait for the control before judging absence.
    deadline = time.monotonic() + max(10.0, min(60.0, _left(ctx, 300.0) - 60.0))
    listed: list[str] = []
    while True:
        listed = _portal_ids_named(ap, control_name)
        if listed or time.monotonic() > deadline:
            break
        time.sleep(1.0)
    assert listed == [cid], f"ListPortals shows {len(listed)} portal(s) under the control's name"
    stray = _portal_ids_named(ap, refused_name)
    assert stray == [], f"the refused request left {len(stray)} portal(s) under its name"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
