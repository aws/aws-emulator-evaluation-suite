"""suggest-max-results-above-bound-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "suggest-max-results-above-bound-rejected"
GROUP = "validation"
SERVICES = ["geo-places"]

_BIAS = [-104.99428, 39.75594]
_QUERY = "Coors Fiel"
_SMALL = 3
_BOUND = 100


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) the call is refused with; an acceptance raises with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded with {result!r}")


def _suggest(places, limit):
    return places.suggest(QueryText=_QUERY, BiasPosition=_BIAS, MaxResults=limit)


@tags("axis:rejection", "cap:c5", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Suggest returns no more suggestions than MaxResults, accepts the bound of 100,
    and refuses 101 with ValidationException naming the bound.

    Reference: https://docs.aws.amazon.com/location/latest/developerguide/suggest.html
    """
    places = ctx.client("geo-places")

    small = _suggest(places, _SMALL).get("ResultItems")
    assert isinstance(small, list) and 1 <= len(small) <= _SMALL, (
        f"MaxResults={_SMALL} gave {small!r}, expected 1..{_SMALL} suggestions"
    )

    at_bound = _suggest(places, _BOUND).get("ResultItems")
    assert isinstance(at_bound, list) and len(small) <= len(at_bound) <= _BOUND, (
        f"MaxResults={_BOUND} gave {len(at_bound) if isinstance(at_bound, list) else at_bound!r} "
        f"suggestions, expected between {len(small)} and {_BOUND}"
    )

    got = _refusal(lambda: _suggest(places, _BOUND + 1))
    assert got == ("ValidationException", f"'MaxResults' must not be greater than {_BOUND}"), (
        f"MaxResults={_BOUND + 1} was refused with {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
