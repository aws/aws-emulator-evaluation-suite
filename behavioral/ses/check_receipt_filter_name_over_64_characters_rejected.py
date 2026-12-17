"""receipt-filter-name-over-64-characters-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "receipt-filter-name-over-64-characters-rejected"
GROUP = "receipt-filters"
SERVICES = ["ses"]

_LIMIT = 64


def _remove(ses, name: str):
    """Teardown for one receipt filter; a failed delete raises."""
    return lambda: ses.delete_receipt_filter(FilterName=name)


def _rejection(ses, name: str, ip_filter: dict) -> tuple[str, str]:
    """Create ``name`` expecting a refusal; return (code, message). An accepted create is removed and raises."""
    try:
        ses.create_receipt_filter(Filter={"Name": name, "IpFilter": ip_filter})
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    _remove(ses, name)()
    raise AssertionError(f"a {len(name)}-character filter name was accepted")


def _names(ses) -> set:
    return {f["Name"] for f in ses.list_receipt_filters()["Filters"]}


def _until_listed(ses, name: str, budget_s: float = 30.0) -> set:
    deadline = time.monotonic() + budget_s
    while True:
        names = _names(ses)
        if name in names:
            return names
        if time.monotonic() > deadline:
            raise AssertionError(f"filter of {len(name)} characters never listed")
        time.sleep(1.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A receipt filter name holds at most 64 characters: a 64-character name with a period is
    created and listed, the same name with one more character is refused and never listed.

    Reference: https://docs.aws.amazon.com/ses/latest/APIReference/API_ReceiptFilter.html
    Reference: https://docs.aws.amazon.com/ses/latest/dg/receiving-email-ip-filtering-console-walkthrough.html
    """
    ses = ctx.client("ses")
    stem = ctx.unique_name("sim2real-ipflen")
    assert len(stem) < _LIMIT, f"generated stem is already {len(stem)} characters"
    # A period sits inside the legal name: the console guide lists it among the allowed characters.
    at_limit = stem + "." + "a" * (_LIMIT - len(stem) - 1)
    over_limit = at_limit + "b"
    assert (len(at_limit), len(over_limit)) == (_LIMIT, _LIMIT + 1), (
        f"built names of {len(at_limit)} and {len(over_limit)} characters"
    )
    ip_filter = {"Cidr": "192.0.2.10/32", "Policy": "Block"}

    ses.create_receipt_filter(Filter={"Name": at_limit, "IpFilter": ip_filter})
    ctx.on_cleanup(_remove(ses, at_limit))
    _until_listed(ses, at_limit)

    got = _rejection(ses, over_limit, ip_filter)
    expected = ("InvalidParameterValue", f"Not a valid filterName: {over_limit}")
    assert got == expected, f"65-character name: expected {expected!r}, got {got!r}"

    names = _names(ses)
    assert over_limit not in names, "the refused 65-character name is listed"
    assert at_limit in names, "the 64-character filter vanished after the refusal"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
