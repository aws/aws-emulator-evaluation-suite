"""receipt-filter-policy-outside-allow-and-block-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "receipt-filter-policy-outside-allow-and-block-rejected"
GROUP = "receipt-filters"
SERVICES = ["ses"]

_ENUM_MESSAGE = (
    "1 validation error detected: Value at 'filter.ipFilter.policy' failed to satisfy "
    "constraint: Member must satisfy enum value set: [Allow, Block]"
)


def _filter(name: str, policy: str) -> dict:
    return {"Name": name, "IpFilter": {"Cidr": "198.51.100.0/24", "Policy": policy}}


def _stored_policies(ses, names: set[str]) -> dict[str, str]:
    """Policy of each of ``names`` that ListReceiptFilters returns."""
    return {
        f["Name"]: f["IpFilter"]["Policy"]
        for f in ses.list_receipt_filters()["Filters"]
        if f["Name"] in names
    }


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateReceiptFilter stores the policies Allow and Block, and refuses any other value, a
    lower-case 'allow' included, with ValidationError naming the enum, storing nothing.

    Reference: https://docs.aws.amazon.com/ses/latest/APIReference/API_ReceiptIpFilter.html
    """
    ses = ctx.client("ses")
    accepted = {}
    for policy in ("Allow", "Block"):
        name = ctx.unique_name("sim2real-rp-")
        ses.create_receipt_filter(Filter=_filter(name, policy))
        ctx.on_cleanup(lambda n=name: ses.delete_receipt_filter(FilterName=n))
        accepted[name] = policy
    stored = _stored_policies(ses, set(accepted))
    assert stored == accepted, f"ListReceiptFilters returned policies {stored!r}, expected {accepted!r}"

    refused = {}
    for policy in ("Deny", "allow"):
        name = ctx.unique_name("sim2real-rp-")
        try:
            ses.create_receipt_filter(Filter=_filter(name, policy))
        except ClientError as exc:
            refused[name] = (policy, exc.response["Error"]["Code"], exc.response["Error"]["Message"])
            continue
        ctx.on_cleanup(lambda n=name: ses.delete_receipt_filter(FilterName=n))
        raise AssertionError(f"a filter with Policy {policy!r} was accepted")
    for name, (policy, code, message) in refused.items():
        assert (code, message) == ("ValidationError", _ENUM_MESSAGE), (
            f"Policy {policy!r} gave {(code, message)!r}"
        )

    leaked = _stored_policies(ses, set(refused))
    assert leaked == {}, f"refused filters were stored anyway: {leaked!r}"
    assert _stored_policies(ses, set(accepted)) == accepted, "the accepted filters changed"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
