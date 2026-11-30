"""water-dimension-values-unissued-next-token-rejected."""
from __future__ import annotations

import base64
import datetime as dt
import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "water-dimension-values-unissued-next-token-rejected"
GROUP = "data-plane"
SERVICES = ["sustainability"]

# A well-formed, in-length continuation token that the service never handed out.
_FOREIGN_TOKEN = base64.b64encode(json.dumps({"page": 7, "cursor": "not-minted"}).encode()).decode()


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetEstimatedWaterAllocationDimensionValues refuses a NextToken it never issued with
    ValidationException; the same query with no token succeeds before and after, holding at most
    MaxResults REGION entries, and its results are unchanged by the refused call.
    """
    api = ctx.client("sustainability", region="us-east-1")  # the service is served from us-east-1 only
    window = _last_full_years(2)
    query = {"TimePeriod": window, "Dimensions": ["REGION"], "MaxResults": 1}

    first = api.get_estimated_water_allocation_dimension_values(**query)
    page = first["Results"]
    assert isinstance(page, list) and len(page) <= 1, (
        f"a token-less first page with MaxResults=1 returned {page!r}"
    )
    assert all(entry["Dimension"] == "REGION" for entry in page), (
        f"first page carried a dimension other than REGION: {page!r}"
    )
    assert all(isinstance(entry["Value"], str) and 0 < len(entry["Value"]) <= 256 for entry in page), (
        f"a REGION entry's Value is not a 1-256 character string: {page!r}"
    )

    code, message = _refusal(
        lambda: api.get_estimated_water_allocation_dimension_values(
            **query, NextToken=_FOREIGN_TOKEN
        )
    )
    assert code == "ValidationException", f"an unissued NextToken was refused with {code!r}"
    expected = "Invalid input: invalid next token: must be a valid token string"
    assert message == expected, f"an unissued NextToken was refused with message {message!r}"

    again = api.get_estimated_water_allocation_dimension_values(**query)
    assert again["Results"] == page, (
        f"the token-less query changed after the refusal: {page!r} then {again['Results']!r}"
    )


def _last_full_years(count: int) -> dict:
    """A window of the ``count`` calendar years before the current one, year-aligned at both ends."""
    year = dt.datetime.now(dt.timezone.utc).year
    return {
        "Start": dt.datetime(year - count, 1, 1, tzinfo=dt.timezone.utc),
        "End": dt.datetime(year, 1, 1, tzinfo=dt.timezone.utc),
    }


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
