"""carbon-emissions-next-token-bound-to-its-query-rejected."""
from __future__ import annotations

import datetime as dt

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "carbon-emissions-next-token-bound-to-its-query-rejected"
GROUP = "pagination"
SERVICES = ["sustainability"]

UNBOUND_TOKEN = "Invalid input: invalid next token: must be associated to a previous request"


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A GetEstimatedCarbonEmissions NextToken resumes only the query that issued it: a changed
    TimePeriod, GroupBy or EmissionsTypes is refused with ValidationException, while the unchanged
    query keeps returning the second entry of the full listing before and after the refusals.
    """
    api = ctx.client("sustainability", region="us-east-1")  # served from us-east-1 only
    first_month, last_month = _month_window(24)
    query = {"TimePeriod": {"Start": first_month, "End": last_month}, "GroupBy": ["REGION"]}

    listing = api.get_estimated_carbon_emissions(**query, MaxResults=5000)
    assert not listing.get("NextToken"), "a 5000-entry page of this query still carried a NextToken"
    everything = [_key(r) for r in listing["Results"]]
    assert len(everything) >= 2, (
        f"the query needs at least two entries to issue a NextToken; it returned {everything!r}"
    )

    head = api.get_estimated_carbon_emissions(**query, MaxResults=1)
    assert [_key(r) for r in head["Results"]] == everything[:1], (
        f"the first one-entry page {head['Results']!r} is not the first entry of {everything!r}"
    )
    token = head["NextToken"]

    resumed = api.get_estimated_carbon_emissions(**query, MaxResults=1, NextToken=token)
    assert [_key(r) for r in resumed["Results"]] == everything[1:2], (
        f"the issued token resumed at {resumed['Results']!r}, not at {everything[1:2]!r}"
    )

    later_start = {"Start": _shift_month(first_month, 1), "End": last_month}
    changes = {
        "TimePeriod": {"TimePeriod": later_start, "GroupBy": ["REGION"]},
        "GroupBy": {"TimePeriod": query["TimePeriod"], "GroupBy": ["SERVICE"]},
        "EmissionsTypes": {**query, "EmissionsTypes": ["TOTAL_LBM_CARBON_EMISSIONS"]},
    }
    for member, changed in changes.items():
        code, message = _refused(
            lambda c=changed: api.get_estimated_carbon_emissions(**c, MaxResults=1, NextToken=token)
        )
        assert (code, message) == ("ValidationException", UNBOUND_TOKEN), (
            f"the token replayed with a different {member} was answered {code!r}: {message!r}"
        )

    again = api.get_estimated_carbon_emissions(**query, MaxResults=1, NextToken=token)
    assert [_key(r) for r in again["Results"]] == everything[1:2], (
        f"after the refusals the issued token resumed at {again['Results']!r}, not {everything[1:2]!r}"
    )


def _key(entry: dict) -> tuple:
    """An emissions entry identified by its period start and its dimension values."""
    return entry["TimePeriod"]["Start"].isoformat(), tuple(sorted(entry["DimensionsValues"].items()))


def _shift_month(moment: dt.datetime, months: int) -> dt.datetime:
    index = moment.year * 12 + moment.month - 1 + months
    return moment.replace(year=index // 12, month=index % 12 + 1)


def _month_window(months: int) -> tuple[dt.datetime, dt.datetime]:
    """The ``months`` whole calendar months that end where the current month begins."""
    today = dt.datetime.now(dt.timezone.utc)
    end = dt.datetime(today.year, today.month, 1, tzinfo=dt.timezone.utc)
    return _shift_month(end, -months), end


def _refused(call) -> tuple[str, str]:
    """Code and message of the error ``call`` raises; an accepted call fails the check."""
    try:
        accepted = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message", "")
    raise AssertionError(f"the request was accepted and answered {accepted.get('Results')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
