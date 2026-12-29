"""next-token-refused-by-another-operation-rejected."""
from __future__ import annotations

import datetime as dt

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "next-token-refused-by-another-operation-rejected"
GROUP = "pagination"
SERVICES = ["sustainability"]

UNBOUND_TOKEN = "Invalid input: invalid next token: must be associated to a previous request"


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A NextToken issued by GetEstimatedCarbonEmissionsDimensionValues is refused with
    ValidationException by GetEstimatedWaterAllocationDimensionValues sent the same TimePeriod,
    Dimensions and MaxResults, which that operation serves without the token; the issuer still resumes.
    """
    api = ctx.client("sustainability", region="us-east-1")  # served from us-east-1 only
    now = dt.datetime.now(dt.timezone.utc)
    month_start = dt.datetime(now.year, now.month, 1, tzinfo=dt.timezone.utc)
    window = {"Start": month_start.replace(year=month_start.year - 2), "End": month_start}
    request = {"TimePeriod": window, "Dimensions": ["REGION"], "MaxResults": 1}

    first = api.get_estimated_carbon_emissions_dimension_values(**request)
    token = first.get("NextToken")
    assert token, f"a one-value page of every REGION carried no NextToken: {first['Results']!r}"
    served = api.get_estimated_carbon_emissions_dimension_values(**request, NextToken=token)
    assert len(served["Results"]) == 1, f"the issuing operation resumed with {served['Results']!r}"
    second = served["Results"][0]
    assert second != first["Results"][0], f"the token resumed at the first value again: {second!r}"

    untokened = api.get_estimated_water_allocation_dimension_values(**request)
    assert isinstance(untokened["Results"], list) and len(untokened["Results"]) <= 1, (
        f"the water request without a token answered {untokened['Results']!r}"
    )
    code, message = _error_of(
        lambda: api.get_estimated_water_allocation_dimension_values(**request, NextToken=token)
    )
    assert (code, message) == ("ValidationException", UNBOUND_TOKEN), (
        f"GetEstimatedWaterAllocationDimensionValues answered the carbon token with {code!r}: {message!r}"
    )

    replay = api.get_estimated_carbon_emissions_dimension_values(**request, NextToken=token)
    assert replay["Results"] == [second], (
        f"the issuing operation resumed at {replay['Results']!r} after the refusal, not {second!r}"
    )


def _error_of(call) -> tuple[str, str]:
    """The error code and message ``call`` is refused with; acceptance fails the check."""
    try:
        reply = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message", "")
    raise AssertionError(f"a token from another operation was accepted: {reply.get('Results')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
