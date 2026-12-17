"""receipt-filter-name-outside-its-grammar-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "receipt-filter-name-outside-its-grammar-rejected"
GROUP = "receipt-filters"
SERVICES = ["ses"]

_NAME_MAX = 64
_CIDR = "192.0.2.0/24"


def _filter_names(ses) -> set[str]:
    """Every receipt filter name in the Region (the operation returns them all at once)."""
    return {f["Name"] for f in ses.list_receipt_filters()["Filters"]}


def _create(ses, name: str) -> None:
    ses.create_receipt_filter(
        Filter={"Name": name, "IpFilter": {"Cidr": _CIDR, "Policy": "Block"}}
    )


def _refusal(ctx, ses, name: str) -> tuple[str, str]:
    """(Code, Message) of creating filter ``name``; a success registers its delete and raises."""
    try:
        _create(ses, name)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    ctx.on_cleanup(lambda n=name: ses.delete_receipt_filter(FilterName=n))
    raise AssertionError(f"a filter named {name!r} ({len(name)} chars) was accepted")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A 64-character receipt filter name and a name with a period are accepted, while 65 characters,
    a leading dash, a trailing underscore or a space is refused with InvalidParameterValue naming it
    and stores nothing.

    Reference: https://docs.aws.amazon.com/ses/latest/APIReference/API_ReceiptFilter.html
    """
    ses = ctx.client("ses")
    stem = ctx.unique_name("sim2real-rf_")
    longest = stem + "0" * (_NAME_MAX - len(stem))

    _create(ses, longest)
    ctx.on_cleanup(lambda: ses.delete_receipt_filter(FilterName=longest))
    assert longest in _filter_names(ses), (
        f"the {len(longest)}-character filter is missing from ListReceiptFilters"
    )

    refused = {
        "one past the length limit": longest + "0",
        "a leading dash": "-" + stem,
        "a trailing underscore": stem + "_",
        "a space": stem + " x1",
    }
    for why, name in refused.items():
        got = _refusal(ctx, ses, name)
        assert got == ("InvalidParameterValue", f"Not a valid filterName: {name}"), (
            f"a filter name with {why} gave {got!r}"
        )

    names = _filter_names(ses)
    stored = sorted(n for n in refused.values() if n in names)
    assert stored == [], f"refused filter names were stored anyway: {stored!r}"
    assert longest in names, "the accepted 64-character filter vanished after the refusals"

    # AWS accepts a period inside the name, beyond the letters, digits, underscores and dashes
    # the member documentation lists.
    dotted = stem + ".x1"
    _create(ses, dotted)
    ctx.on_cleanup(lambda: ses.delete_receipt_filter(FilterName=dotted))
    assert dotted in _filter_names(ses), f"the filter {dotted!r} is missing from ListReceiptFilters"

    ses.delete_receipt_filter(FilterName=longest)
    assert longest not in _filter_names(ses), "the 64-character filter is still listed after delete"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
