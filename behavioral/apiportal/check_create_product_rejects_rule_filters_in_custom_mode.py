"""create-product-rejects-rule-filters-in-custom-mode."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-product-rejects-rule-filters-in-custom-mode"
GROUP = "validation"
SERVICES = ["apiportal"]

_PRODUCT_ID = re.compile(r"^[a-z0-9]{10,30}$")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises, quoting the response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was accepted, expected a refusal: {result!r}")


def _ids_named(ap, name: str) -> list[str]:
    return [
        item["productId"]
        for page in ap.get_paginator("list_products").paginate()
        for item in page["items"]
        if item["displayName"] == name
    ]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CUSTOM product given ruleFilters is refused and nothing is created, while the same
    request without ruleFilters creates the product.
    """
    ap = ctx.client("apiportal")
    name = ctx.unique_name("sim2real-ap-custom-")
    custom = {"apiSelectionMode": "CUSTOM"}
    with_filters = dict(custom, ruleFilters=[{"key": "METHOD", "values": ["GET"]}])

    def _create(selection: dict):
        resp = ap.create_product(
            displayName=name, tags={"sim2real": CHECK}, apiSelectionConfiguration=selection
        )
        pid = resp["productId"]
        ctx.on_cleanup(
            _teardown(lambda p=pid: ap.delete_product(productId=p), "ResourceNotFoundException")
        )
        return resp

    got = _refusal(lambda: _create(with_filters))
    assert got == (
        "BadRequestException",
        "ruleFilters is only allowed when apiSelectionMode is RULE_BASED",
    ), f"CUSTOM with ruleFilters answered {got!r}"

    resp = _create(custom)
    pid = resp["productId"]
    assert _PRODUCT_ID.match(pid), f"CreateProduct returned productId {pid!r}"
    assert resp["apiSelectionConfiguration"] == custom, (
        f"the created product reports apiSelectionConfiguration {resp['apiSelectionConfiguration']!r}"
    )

    # The positive control is listed once it is visible; the refused request left no twin.
    left = ctx.time_left()
    deadline = time.monotonic() + min(120.0, left - 30.0 if left is not None else 120.0)
    while True:
        ids = _ids_named(ap, name)
        if pid in ids:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"ListProducts never listed the created product; saw {len(ids)}")
        time.sleep(2)
    assert ids == [pid], f"{len(ids)} products carry the name, expected only the accepted one"

    got = ap.get_product(productId=pid)
    assert "ruleFilters" not in got["apiSelectionConfiguration"], (
        f"GetProduct reports apiSelectionConfiguration {got['apiSelectionConfiguration']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
