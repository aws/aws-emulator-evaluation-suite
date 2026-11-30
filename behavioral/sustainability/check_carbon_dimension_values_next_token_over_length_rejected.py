"""carbon-dimension-values-next-token-over-length-rejected."""
from __future__ import annotations

import datetime as dt

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "carbon-dimension-values-next-token-over-length-rejected"
GROUP = "data-plane"
SERVICES = ["sustainability"]

_TOKEN_MAX = 2000  # NextToken length constraint, 1..2000
_UNISSUED = "Invalid input: invalid next token: must be a valid token string"


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetEstimatedCarbonEmissionsDimensionValues refuses a 2001-character NextToken for its length,
    while a 2000-character one passes the length rule and is refused only as a token never issued.
    """
    api = ctx.client("sustainability", region="us-east-1")  # the service is served from us-east-1 only
    query = {"TimePeriod": _last_full_months(3), "Dimensions": ["SERVICE"], "MaxResults": 2}

    control = api.get_estimated_carbon_emissions_dimension_values(**query)
    assert isinstance(control["Results"], list) and len(control["Results"]) <= 2, (
        f"a token-less query with MaxResults=2 returned {control['Results']!r}"
    )

    at_limit = "q" * _TOKEN_MAX
    code, message = _refusal(
        lambda: api.get_estimated_carbon_emissions_dimension_values(**query, NextToken=at_limit)
    )
    assert code == "ValidationException", f"a {_TOKEN_MAX}-character token was refused with {code!r}"
    assert message == _UNISSUED, f"a {_TOKEN_MAX}-character token was refused with message {message!r}"

    over_limit = at_limit + "q"
    code, message = _refusal(
        lambda: api.get_estimated_carbon_emissions_dimension_values(**query, NextToken=over_limit)
    )
    assert code == "ValidationException", (
        f"a {_TOKEN_MAX + 1}-character token was refused with {code!r}"
    )
    too_long = (
        "1 validation error detected: Value at 'nextToken' failed to satisfy constraint: "
        f"Member must have length less than or equal to {_TOKEN_MAX}"
    )
    assert message == too_long, (
        f"a {_TOKEN_MAX + 1}-character token was refused with message {message!r}"
    )


def _last_full_months(count: int) -> dict:
    """The ``count`` whole calendar months before the current one, month-aligned at both ends."""
    now = dt.datetime.now(dt.timezone.utc)
    end = dt.datetime(now.year, now.month, 1, tzinfo=dt.timezone.utc)
    months = end.year * 12 + end.month - 1 - count
    start = dt.datetime(months // 12, months % 12 + 1, 1, tzinfo=dt.timezone.utc)
    return {"Start": start, "End": end}


def _refusal(call) -> tuple[str, str]:
    """The error code and message ``call`` is refused with; a success raises with what came back."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded and returned {answer!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
