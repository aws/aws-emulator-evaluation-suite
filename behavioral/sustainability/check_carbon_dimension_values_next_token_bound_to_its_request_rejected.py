"""carbon-dimension-values-next-token-bound-to-its-request-rejected."""
from __future__ import annotations

import datetime as dt

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "carbon-dimension-values-next-token-bound-to-its-request-rejected"
GROUP = "pagination"
SERVICES = ["sustainability"]

UNBOUND_TOKEN = "Invalid input: invalid next token: must be associated to a previous request"


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A GetEstimatedCarbonEmissionsDimensionValues NextToken is refused with ValidationException
    when Dimensions or TimePeriod differ from the request that issued it; that request with the same
    token resumes at the second value of the full listing before and after.
    """
    api = ctx.client("sustainability", region="us-east-1")  # served from us-east-1 only
    window = _months_before_now(24)
    request = {"TimePeriod": window, "Dimensions": ["REGION", "SERVICE"]}

    full = api.get_estimated_carbon_emissions_dimension_values(**request, MaxResults=5000)
    assert not full.get("NextToken"), "a 5000-value page of this request still carried a NextToken"
    values = [(v["Dimension"], v["Value"]) for v in full["Results"]]
    assert len(values) >= 2, f"the request needs two values to issue a NextToken; got {values!r}"

    opening = api.get_estimated_carbon_emissions_dimension_values(**request, MaxResults=1)
    token = opening["NextToken"]

    def resume_values():
        page = api.get_estimated_carbon_emissions_dimension_values(**request, MaxResults=1, NextToken=token)
        return [(v["Dimension"], v["Value"]) for v in page["Results"]]

    before = resume_values()
    assert before == values[1:2], f"the issued token resumed at {before!r}, not at {values[1:2]!r}"

    narrower = {"TimePeriod": window, "Dimensions": ["SERVICE"]}
    shorter = {"TimePeriod": {"Start": _add_months(window["Start"], 1), "End": window["End"]},
               "Dimensions": request["Dimensions"]}
    for member, changed in (("Dimensions", narrower), ("TimePeriod", shorter)):
        code, message = _refusal_of(
            lambda c=changed: api.get_estimated_carbon_emissions_dimension_values(
                **c, MaxResults=1, NextToken=token
            )
        )
        assert (code, message) == ("ValidationException", UNBOUND_TOKEN), (
            f"the token sent with a different {member} drew {code!r}: {message!r}"
        )

    after = resume_values()
    assert after == values[1:2], f"after the refusals the token resumed at {after!r}, not {values[1:2]!r}"


def _add_months(moment: dt.datetime, count: int) -> dt.datetime:
    months = moment.year * 12 + moment.month - 1 + count
    return moment.replace(year=months // 12, month=months % 12 + 1)


def _months_before_now(count: int) -> dict:
    """A month-aligned TimePeriod of ``count`` months ending at the start of the current month."""
    now = dt.datetime.now(dt.timezone.utc)
    end = dt.datetime(now.year, now.month, 1, tzinfo=dt.timezone.utc)
    return {"Start": _add_months(end, -count), "End": end}


def _refusal_of(call) -> tuple[str, str]:
    """The (code, message) a refused ``call`` raises; a call that succeeds fails the check."""
    try:
        reply = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message", "")
    raise AssertionError(f"the request was served instead of refused: {reply.get('Results')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
