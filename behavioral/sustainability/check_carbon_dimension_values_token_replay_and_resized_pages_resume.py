"""carbon-dimension-values-token-replay-and-resized-pages-resume."""
from __future__ import annotations

import datetime as dt

from behavioral_harness import tags

CHECK = "carbon-dimension-values-token-replay-and-resized-pages-resume"
GROUP = "pagination"
SERVICES = ["sustainability"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A GetEstimatedCarbonEmissionsDimensionValues NextToken can be sent twice for the same page,
    and a walk whose MaxResults grows on each page rebuilds the single-page listing in order, with no
    value repeated or lost and no page over its MaxResults.
    """
    api = ctx.client("sustainability", region="us-east-1")  # served from us-east-1 only
    now = dt.datetime.now(dt.timezone.utc)
    end = dt.datetime(now.year, now.month, 1, tzinfo=dt.timezone.utc)
    request = {"TimePeriod": {"Start": end.replace(year=end.year - 2), "End": end},
               "Dimensions": ["REGION", "SERVICE"]}

    whole = api.get_estimated_carbon_emissions_dimension_values(**request, MaxResults=5000)
    assert not whole.get("NextToken"), "a 5000-value page of this request still carried a NextToken"
    expected = _pairs(whole["Results"])
    assert len(expected) >= 3, f"the walk needs at least three values; the request lists {expected!r}"

    first = api.get_estimated_carbon_emissions_dimension_values(**request, MaxResults=1)
    assert _pairs(first["Results"]) == expected[:1], (
        f"the one-value first page {first['Results']!r} is not the head of {expected!r}"
    )
    token = first["NextToken"]

    once = api.get_estimated_carbon_emissions_dimension_values(**request, MaxResults=1, NextToken=token)
    twice = api.get_estimated_carbon_emissions_dimension_values(**request, MaxResults=1, NextToken=token)
    assert _pairs(once["Results"]) == _pairs(twice["Results"]) == expected[1:2], (
        f"the same token answered {once['Results']!r} then {twice['Results']!r}; "
        f"both should be {expected[1:2]!r}"
    )

    walked = _pairs(first["Results"])
    size = 1
    pages = 1
    while token:
        size += 1
        pages += 1
        assert pages <= len(expected) + 1, f"the walk ran past {len(expected) + 1} pages: {walked!r}"
        page = api.get_estimated_carbon_emissions_dimension_values(
            **request, MaxResults=size, NextToken=token
        )
        assert len(page["Results"]) <= size, (
            f"a page asked for at most {size} values returned {len(page['Results'])}: {page['Results']!r}"
        )
        walked.extend(_pairs(page["Results"]))
        token = page.get("NextToken")

    assert walked == expected, f"the resized walk listed {walked!r}; the single page listed {expected!r}"


def _pairs(results: list) -> list:
    return [(v["Dimension"], v["Value"]) for v in results]


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
