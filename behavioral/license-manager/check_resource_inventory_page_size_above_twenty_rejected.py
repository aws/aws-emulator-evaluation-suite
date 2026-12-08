"""resource-inventory-page-size-above-twenty-rejected."""
from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "resource-inventory-page-size-above-twenty-rejected"
GROUP = "inventory"
SERVICES = ["license-manager"]

_NO_ROLE = "Service role not found. Consult setup procedures in License Manager User Guide and create the required role for the service."


def _service_role(ctx) -> None:
    """License Manager answers only once its service-linked role exists in the account."""
    try:
        ctx.client("iam").create_service_linked_role(AWSServiceName="license-manager.amazonaws.com")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidInput":
            raise


def _list(lm, size: int, value: str) -> dict:
    """One inventory page of ``size`` for ``value``; a just-created role is retried a bounded time."""
    for attempt in range(8):
        try:
            return lm.list_resource_inventory(
                MaxResults=size,
                Filters=[{"Name": "resource_id", "Condition": "EQUALS", "Value": value}],
            )
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "AccessDeniedException" or err.get("Message") != _NO_ROLE:
                raise
            time.sleep(min(2 ** attempt, 30))
    raise AssertionError("ListResourceInventory kept answering that its service role is missing")


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListResourceInventory takes a page of at most 20 rows: 20 lists, 21 is refused by name,
    and the refused page size does not stop the same filter listing at 20 afterwards.
    """
    lm = ctx.client("license-manager")
    _service_role(ctx)
    unknown = "i-" + secrets.token_hex(8) + "f"

    first = _list(lm, 20, unknown)
    assert first["ResourceInventoryList"] == [], (
        f"an instance id nobody launched listed rows: {first['ResourceInventoryList']!r}")

    got = _refusal(lambda: _list(lm, 21, unknown))
    assert got == ("InvalidParameterValueException",
                   "Invalid parameter value. Valid range is from 1 to 20 for MaxResults"), (
        f"a page size of 21 was refused with {got!r}")

    again = _list(lm, 20, unknown)
    assert again["ResourceInventoryList"] == [], (
        f"the page of 20 after the refusal listed rows: {again['ResourceInventoryList']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
