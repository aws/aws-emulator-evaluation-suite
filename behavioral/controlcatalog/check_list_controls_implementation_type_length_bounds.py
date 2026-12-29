"""list-controls-implementation-type-length-bounds."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-controls-implementation-type-length-bounds"
GROUP = "limits"
SERVICES = ["controlcatalog"]

_TYPE_REFUSAL = (
    "ValidationException",
    "1 validation error detected: Value at 'filter.implementations.types' failed to satisfy "
    "constraint: Member must satisfy constraint: [Member must have length less than or equal "
    "to 2048, Member must have length greater than or equal to 7, Member must satisfy regular "
    "expression pattern: [A-Za-z0-9]+(::[A-Za-z0-9_]+){2,3}]",
)


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the filter was expected to be refused, but ListControls answered {answer!r}")


def _types_filter(value):
    return {"Implementations": {"Types": [value]}}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An Implementations.Types filter value is 7 to 2048 characters: a well-formed type of
    exactly 7 and of exactly 2048 characters is accepted and matches no control, while 6 and
    2049 characters are refused with ValidationException."""
    cc = ctx.client("controlcatalog", config=Config(parameter_validation=False))

    shortest = "K::R::S"
    longest = "K" * 2042 + "::R::S"
    assert (len(shortest), len(longest)) == (7, 2048), "boundary values were built at the wrong length"

    for value in (shortest, longest):
        page = cc.list_controls(MaxResults=5, Filter=_types_filter(value))
        assert page["Controls"] == [], (
            f"a {len(value)}-character type no control carries should match nothing, "
            f"got {len(page['Controls'])} control(s)"
        )
        assert "NextToken" not in page, f"an empty {len(value)}-character match returned a NextToken"

    for value in ("K::R:S", "K" * 2043 + "::R::S"):
        got = _refusal(lambda v=value: cc.list_controls(MaxResults=5, Filter=_types_filter(v)))
        assert got == _TYPE_REFUSAL, f"a {len(value)}-character type: expected {_TYPE_REFUSAL!r}, got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
