"""list-controls-implementation-type-segment-grammar."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-controls-implementation-type-segment-grammar"
GROUP = "filtering"
SERVICES = ["controlcatalog"]

_PATTERN_REFUSAL = (
    "ValidationException",
    "1 validation error detected: Value at 'filter.implementations.types' failed to satisfy "
    "constraint: Member must satisfy constraint: [Member must have length less than or equal "
    "to 2048, Member must have length greater than or equal to 7, Member must satisfy regular "
    "expression pattern: [A-Za-z0-9]+(::[A-Za-z0-9_]+){2,3}]",
)


def _refusal_of(call):
    """(code, message) that ``call`` is refused with; acceptance raises."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"ListControls accepted a type off the grammar and answered {answer!r}")


def _types(value):
    return {"Implementations": {"Types": [value]}}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An Implementations.Types value is an alphanumeric head and two or three '::' segments of
    letters, digits or underscores: three and four segments are accepted, a published type
    scopes to its own controls, and one or four separators, a hyphen or a head underscore are refused."""
    cc = ctx.client("controlcatalog", config=Config(parameter_validation=False))

    for legal in ("Zv::Unused::Kind", "Zv::Un_used::Kind::Part_2"):
        found = cc.list_controls(MaxResults=5, Filter=_types(legal))
        assert found["Controls"] == [], f"the unused type {legal!r} matched {len(found['Controls'])} control(s)"

    published = "AWS::Config::ConfigRule"
    scoped = cc.list_controls(MaxResults=10, Filter=_types(published))["Controls"]
    assert scoped, f"the published type {published} should match at least one control"
    off_type = [c["Implementation"]["Type"] for c in scoped if c["Implementation"]["Type"] != published]
    assert not off_type, f"filtering by {published} returned controls of type(s) {sorted(set(off_type))}"

    for illegal in (
        "Zv::Unused",
        "Zv::Unused::Kind::Part::Extra",
        "Zv::Un-used::Kind",
        "Z_v::Unused::Kind",
    ):
        got = _refusal_of(lambda v=illegal: cc.list_controls(MaxResults=5, Filter=_types(v)))
        assert got == _PATTERN_REFUSAL, f"type {illegal!r}: expected {_PATTERN_REFUSAL!r}, got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
