"""search-nearby-unlisted-category-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "search-nearby-unlisted-category-rejected"
GROUP = "filters"
SERVICES = ["geo-places"]

_CENTRE = [-122.6765, 45.5231]  # downtown Portland, Oregon
_RADIUS_M = 3000
_CATEGORY = "petrol-gasoline_station"
_UNLISTED = "orbital_launch_pad_q"


def _refusal(fn) -> tuple:
    """The error code and message ``fn`` raises; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call answered {result!r}")


@tags("axis:rejection", "cap:c5", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A category inclusion filter returns only places of a listed category, and the same request
    with one unlisted category id beside it is refused with ValidationException naming that id.

    Reference: https://docs.aws.amazon.com/location/latest/developerguide/places-filtering.html
    """
    geo = ctx.client("geo-places")

    control = geo.search_nearby(
        QueryPosition=_CENTRE, QueryRadius=_RADIUS_M, MaxResults=10,
        Filter={"IncludeCategories": [_CATEGORY]},
    )["ResultItems"]
    assert control, f"no {_CATEGORY!r} place was found within {_RADIUS_M} m"
    for item in control:
        ids = {c.get("Id") for c in item.get("Categories", [])}
        assert _CATEGORY in ids, f"inclusion filter returned {item.get('Title')!r} with categories {sorted(ids)!r}"

    code, message = _refusal(lambda: geo.search_nearby(
        QueryPosition=_CENTRE, QueryRadius=_RADIUS_M, MaxResults=10,
        Filter={"IncludeCategories": [_CATEGORY, _UNLISTED]},
    ))
    assert code == "ValidationException", f"an unlisted category id was refused with {code!r}"
    expected = (
        f"'Filter.IncludeCategories' contains the following entries that are invalid Category IDs: "
        f"{_UNLISTED}. For more information about the list of supported Category IDs, see "
        "https://docs.aws.amazon.com/location/latest/developerguide/places-filtering.html#place-categories"
    )
    assert message == expected, f"refusal message was {message!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
