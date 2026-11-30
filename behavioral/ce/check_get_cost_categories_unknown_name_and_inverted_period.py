"""get-cost-categories-unknown-name-and-inverted-period."""
from __future__ import annotations

import datetime

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-cost-categories-unknown-name-and-inverted-period"
GROUP = "cost-categories-validation"
SERVICES = ["ce"]

_INVERTED_PERIOD = (
    "ValidationException",
    "Start date (and hour) should be before end date (and hour)",
)


def _error(fn):
    """(Error.Code, Error.Message) of the ClientError fn() raises; an unexpected success fails."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected the call to be rejected, but it succeeded: {result!r}")


def expect_error(fn, code, message):
    got_code, got_message = _error(fn)
    assert got_code == code, f"expected {code}, got {got_code}: {got_message!r}"
    assert got_message == message, f"expected message {message!r}, got {got_message!r}"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetCostCategories over an unknown CostCategoryName reports an empty value list rather
    than an error, and flipping that same request's TimePeriod so End precedes Start is rejected
    with its exact ValidationException instead of the empty-value response its legal neighbor gets."""
    ce = ctx.client("ce")
    unknown_name = ctx.unique_name("sim2real-ce-unknown-category-")

    # Last calendar month, derived from today so the window stays inside the lookback period.
    this_month = datetime.date.today().replace(day=1)
    last_month = (this_month - datetime.timedelta(days=1)).replace(day=1)
    well_ordered = {"Start": last_month.isoformat(), "End": this_month.isoformat()}
    inverted = {"Start": this_month.isoformat(), "End": last_month.isoformat()}

    # The legal neighbor: a well-ordered one-month window with an unknown CostCategoryName
    # succeeds and reports no values for it, rather than erroring on the unknown name.
    control = ce.get_cost_categories(TimePeriod=well_ordered, CostCategoryName=unknown_name)
    assert control["CostCategoryValues"] == [], (
        f"an unknown CostCategoryName must report an empty value list, got "
        f"{control['CostCategoryValues']!r}"
    )
    assert control["ReturnSize"] == 0, f"expected ReturnSize 0, got {control['ReturnSize']!r}"
    assert control["TotalSize"] == 0, f"expected TotalSize 0, got {control['TotalSize']!r}"

    # Same CostCategoryName, same window, only End and Start swapped: rejected.
    expect_error(
        lambda: ce.get_cost_categories(TimePeriod=inverted, CostCategoryName=unknown_name),
        *_INVERTED_PERIOD,
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
