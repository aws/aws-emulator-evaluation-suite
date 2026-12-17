"""receipt-filter-policy-outside-allow-block-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "receipt-filter-policy-outside-allow-block-rejected"
GROUP = "receipt-filters"
SERVICES = ["ses"]


def _drop_filter(ses, name: str):
    """Teardown deleting one receipt filter; any error from the delete propagates."""
    return lambda: ses.delete_receipt_filter(FilterName=name)


def _refused(ses, call, name: str) -> tuple[str, str]:
    """(code, message) of the refusal ``call`` raises; a success schedules the filter's delete and raises."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    _drop_filter(ses, name)()
    raise AssertionError(f"filter {name!r} was accepted although it should be refused: {answer!r}")


def _filters(ses) -> dict:
    return {f["Name"]: f["IpFilter"] for f in ses.list_receipt_filters()["Filters"]}


def _wait_listed(ses, wanted: dict, budget_s: float = 30.0) -> dict:
    """Poll ListReceiptFilters until every name in ``wanted`` lists with that IpFilter."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = _filters(ses)
        if all(seen.get(n) == f for n, f in wanted.items()):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"expected filters {wanted!r} to list, saw {seen!r}")
        time.sleep(1.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A receipt IP filter's Policy takes only Allow or Block: both are stored as sent, Deny is
    refused and nothing is stored under its name until the same filter is sent with Allow.

    Reference: https://docs.aws.amazon.com/ses/latest/APIReference/API_ReceiptIpFilter.html
    """
    ses = ctx.client("ses")
    allow_name = ctx.unique_name("sim2real-ipf-allow")
    block_name = ctx.unique_name("sim2real-ipf-block")
    odd_name = ctx.unique_name("sim2real-ipf-deny")
    allow = {"Cidr": "192.0.2.0/24", "Policy": "Allow"}
    block = {"Cidr": "198.51.100.0/24", "Policy": "Block"}

    ses.create_receipt_filter(Filter={"Name": allow_name, "IpFilter": allow})
    ctx.on_cleanup(_drop_filter(ses, allow_name))
    ses.create_receipt_filter(Filter={"Name": block_name, "IpFilter": block})
    ctx.on_cleanup(_drop_filter(ses, block_name))
    _wait_listed(ses, {allow_name: allow, block_name: block})

    deny = {"Cidr": "203.0.113.0/24", "Policy": "Deny"}
    got = _refused(
        ses, lambda: ses.create_receipt_filter(Filter={"Name": odd_name, "IpFilter": deny}), odd_name
    )
    expected = (
        "ValidationError",
        "1 validation error detected: Value at 'filter.ipFilter.policy' failed to satisfy "
        "constraint: Member must satisfy enum value set: [Allow, Block]",
    )
    assert got == expected, f"Policy Deny: expected {expected!r}, got {got!r}"

    after = _filters(ses)
    assert odd_name not in after, f"the refused filter is listed: {after.get(odd_name)!r}"
    assert after.get(allow_name) == allow and after.get(block_name) == block, (
        f"the accepted filters changed after the refusal: {after.get(allow_name)!r}, "
        f"{after.get(block_name)!r}"
    )

    fixed = {"Cidr": "203.0.113.0/24", "Policy": "Allow"}
    ses.create_receipt_filter(Filter={"Name": odd_name, "IpFilter": fixed})
    ctx.on_cleanup(_drop_filter(ses, odd_name))
    _wait_listed(ses, {odd_name: fixed})


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
