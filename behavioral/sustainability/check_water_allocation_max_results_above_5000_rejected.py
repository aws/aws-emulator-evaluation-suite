"""water-allocation-max-results-above-5000-rejected."""
from __future__ import annotations

import datetime as dt

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "water-allocation-max-results-above-5000-rejected"
GROUP = "pagination"
SERVICES = ["sustainability"]

CAP = 5000
CAP_MESSAGE = (
    "1 validation error detected: Value at 'maxResults' failed to satisfy constraint: "
    f"Member must have value less than or equal to {CAP}"
)


def _refused_with(call):
    """(code, message) of a refused call; raises if the call is answered."""
    try:
        resp = call()
    except ClientError as ex:
        return ex.response["Error"]["Code"], ex.response["Error"].get("Message", "")
    raise AssertionError(f"MaxResults above {CAP} was accepted: {resp!r}")


def _last_full_year() -> dict:
    year = dt.datetime.now(dt.timezone.utc).year
    return {
        "Start": dt.datetime(year - 1, 1, 1, tzinfo=dt.timezone.utc),
        "End": dt.datetime(year, 1, 1, tzinfo=dt.timezone.utc),
    }


def _assert_page_served(page: dict, period: dict, label: str) -> None:
    """A served page: a Results list of at most CAP well-formed SERVICE entries inside the window,
    and no NextToken on an empty page."""
    body = {k: v for k, v in page.items() if k != "ResponseMetadata"}
    assert "Results" in body and set(body) <= {"Results", "NextToken"}, (
        f"{label}: response members {sorted(body)}, expected Results and at most NextToken"
    )
    results = body["Results"]
    assert isinstance(results, list) and len(results) <= CAP, (
        f"{label}: Results is {type(results).__name__} of {len(results)}, expected a list of at most {CAP}"
    )
    if not results:
        assert "NextToken" not in body, f"{label}: an empty page carried a NextToken"
    for entry in results:
        missing = {"TimePeriod", "DimensionsValues", "ModelVersion", "AllocationValues"} - set(entry)
        assert not missing, f"{label}: an entry lacks {sorted(missing)}"
        assert set(entry["DimensionsValues"]) == {"SERVICE"}, (
            f"{label}: entry grouped by {sorted(entry['DimensionsValues'])}, expected ['SERVICE']"
        )
        assert period["Start"] <= entry["TimePeriod"]["Start"] < entry["TimePeriod"]["End"] <= period["End"], (
            f"{label}: entry period {entry['TimePeriod']!r} lies outside the queried year"
        )


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetEstimatedWaterAllocation refuses MaxResults=5001 with a ValidationException naming the
    bound of 5000, while the same query at 5000 is served as a well-formed page before and after."""
    # The service is served only from us-east-1, so the client is pinned there.
    water = ctx.client("sustainability", region="us-east-1")
    period = _last_full_year()

    at_cap = water.get_estimated_water_allocation(
        TimePeriod=period, GroupBy=["SERVICE"], MaxResults=CAP
    )
    _assert_page_served(at_cap, period, f"MaxResults={CAP}")

    over = _refused_with(
        lambda: water.get_estimated_water_allocation(
            TimePeriod=period, GroupBy=["SERVICE"], MaxResults=CAP + 1
        )
    )
    assert over == ("ValidationException", CAP_MESSAGE), (
        f"MaxResults={CAP + 1} gave {over!r}, expected ('ValidationException', {CAP_MESSAGE!r})"
    )

    again = water.get_estimated_water_allocation(
        TimePeriod=period, GroupBy=["SERVICE"], MaxResults=CAP
    )
    _assert_page_served(again, period, f"MaxResults={CAP} after the refusal")
    assert again["Results"] == at_cap["Results"] and ("NextToken" in again) == ("NextToken" in at_cap), (
        f"MaxResults={CAP} after the refusal returned {len(again['Results'])} entries "
        f"(NextToken {'NextToken' in again}), before it {len(at_cap['Results'])} "
        f"(NextToken {'NextToken' in at_cap})"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
