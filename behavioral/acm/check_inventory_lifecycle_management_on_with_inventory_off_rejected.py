"""inventory-lifecycle-management-on-with-inventory-off-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'inventory-lifecycle-management-on-with-inventory-off-rejected'
GROUP = 'inventory'
SERVICES = ['acm']

_ALL_REGIONS = {"Mode": "ALL_REGIONS"}
_RULE = "/LifecycleManagement/Status: Lifecycle management can be ENABLED only while Status is ENABLED"
_NO_IDS = "/AccountScope: OrganizationalUnitIds or AccountIds is required when Mode is INCLUDE or EXCLUDE"


def _refused(fn) -> tuple[str, str, int]:
    """(code, message, HTTP status) of the refusal ``fn`` meets; a success raises."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", ""), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"the inventory request was accepted: {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutInventoryConfiguration refuses LifecycleManagement ENABLED while Status is DISABLED; with it
    DISABLED or left out the refusal names only the request's other broken member, and with both broken
    one refusal names both.

    Reference: https://docs.aws.amazon.com/acm/latest/userguide/acm-certificate-actions-setup.html
    """
    acm = ctx.client("acm")
    put = acm.put_inventory_configuration
    # An INCLUDE account scope that names no accounts: broken whatever the account's inventory state.
    no_ids = {"Mode": "INCLUDE"}

    # Legal neighbours: lifecycle management off, or left out, with inventory off. Each is held back
    # only by the empty account scope, so the lifecycle rule does not fire for them.
    for lifecycle in ({"Status": "DISABLED"}, None):
        extra = {} if lifecycle is None else {"LifecycleManagement": lifecycle}
        got = _refused(lambda e=extra: put(
            Status="DISABLED", AccountScope=no_ids, RegionalScope=_ALL_REGIONS, **e
        ))
        assert got == ("ValidationException", _NO_IDS, 400), (
            f"inventory DISABLED with LifecycleManagement {lifecycle!r} and an empty INCLUDE scope "
            f"answered {got!r}, expected ValidationException {_NO_IDS!r} alone with HTTP 400"
        )

    # The one broken thing: lifecycle management ENABLED while inventory is DISABLED.
    alone = _refused(lambda: put(
        Status="DISABLED", LifecycleManagement={"Status": "ENABLED"},
        AccountScope={"Mode": "ALL_ACCOUNTS"}, RegionalScope=_ALL_REGIONS,
    ))
    assert alone == ("ValidationException", _RULE, 400), (
        f"inventory DISABLED with LifecycleManagement ENABLED answered {alone!r}, "
        f"expected ValidationException {_RULE!r} with HTTP 400"
    )

    # The rule does not depend on which scope the request names.
    narrow = _refused(lambda: put(
        Status="DISABLED", LifecycleManagement={"Status": "ENABLED"},
        AccountScope={"Mode": "INCLUDE", "AccountIds": [ctx.account]},
        RegionalScope={"Mode": "INCLUDE", "Regions": [ctx.region]},
    ))
    assert narrow == ("ValidationException", _RULE, 400), (
        f"the same pair scoped to the caller's own account and Region answered {narrow!r}, "
        f"expected ValidationException {_RULE!r} as for the organization-wide scope"
    )

    # Both broken at once: one refusal carries the scope clause and then the lifecycle clause.
    both = _refused(lambda: put(
        Status="DISABLED", LifecycleManagement={"Status": "ENABLED"},
        AccountScope=no_ids, RegionalScope=_ALL_REGIONS,
    ))
    assert both == ("ValidationException", f"{_NO_IDS}; {_RULE}", 400), (
        f"an empty INCLUDE scope with LifecycleManagement ENABLED and inventory DISABLED answered "
        f"{both!r}, expected ValidationException listing {_NO_IDS!r} then {_RULE!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
