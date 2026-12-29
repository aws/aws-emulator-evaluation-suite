"""list-controls-implementation-identifier-length-bounds."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-controls-implementation-identifier-length-bounds"
GROUP = "limits"
SERVICES = ["controlcatalog"]

_IDENTIFIER_REFUSAL = (
    "ValidationException",
    "1 validation error detected: Value at 'filter.implementations.identifiers' failed to "
    "satisfy constraint: Member must satisfy constraint: [Member must have length less than or "
    "equal to 256, Member must have length greater than or equal to 1, Member must satisfy "
    "regular expression pattern: [a-zA-Z0-9_\\.-]+]",
)


def _rejection(call):
    """The (code, message) ``call`` is refused with; an accepted call raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"ListControls accepted an identifier it should refuse: {answer!r}")


def _by_identifier(value):
    return {"Implementations": {"Identifiers": [value]}}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An Implementations.Identifiers filter value is 1 to 256 characters: an unused identifier
    of 1 and of 256 characters is accepted and matches no control, while an empty and a
    257-character identifier are refused with ValidationException."""
    cc = ctx.client("controlcatalog", config=Config(parameter_validation=False))

    for ident in ("x", "x-" * 128):
        result = cc.list_controls(MaxResults=5, Filter=_by_identifier(ident))
        assert result["Controls"] == [], (
            f"a {len(ident)}-character identifier no control uses matched "
            f"{len(result['Controls'])} control(s)"
        )
        assert "NextToken" not in result, f"the empty {len(ident)}-character match carried a NextToken"

    for ident in ("", "x-" * 128 + "x"):
        got = _rejection(lambda i=ident: cc.list_controls(MaxResults=5, Filter=_by_identifier(i)))
        assert got == _IDENTIFIER_REFUSAL, (
            f"a {len(ident)}-character identifier: expected {_IDENTIFIER_REFUSAL!r}, got {got!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
