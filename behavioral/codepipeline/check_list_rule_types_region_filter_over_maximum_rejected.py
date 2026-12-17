"""list-rule-types-region-filter-over-maximum-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'list-rule-types-region-filter-over-maximum-rejected'
GROUP = 'validation'
SERVICES = ['codepipeline']

_MAX_REGION_FILTER = 30


def _refusal(fn) -> tuple[int, str, str]:
    """Status, code and message of the error ``fn`` raises; a success raises, quoting the answer."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], err["Code"], err["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _type_ids(resp) -> set[tuple[str, str, str, str]]:
    return {
        (t["id"]["owner"], t["id"]["category"], t["id"]["provider"], t["id"]["version"])
        for t in resp["ruleTypes"]
    }


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListRuleTypes refuses a regionFilter one character past its 30-character maximum on length,
    while a 30-character value passes the length check and is judged as a Region name instead.

    Reference: https://docs.aws.amazon.com/codepipeline/latest/APIReference/API_ListRuleTypes.html
    """
    cp = ctx.client("codepipeline")

    # Positive control: the caller's own Region is a legal filter and lists rule types.
    unfiltered = _type_ids(cp.list_rule_types())
    own_region = _type_ids(cp.list_rule_types(regionFilter=ctx.region))
    assert unfiltered, "ListRuleTypes with no filter listed no rule types"
    assert own_region == unfiltered, (
        f"filtering on the caller's Region {ctx.region!r} listed {sorted(own_region)!r}, "
        f"but the unfiltered listing was {sorted(unfiltered)!r}"
    )

    at_max = (ctx.region + "-" + "z" * _MAX_REGION_FILTER)[:_MAX_REGION_FILTER]
    over_max = at_max + "z"
    assert len(at_max) == _MAX_REGION_FILTER and len(over_max) == _MAX_REGION_FILTER + 1

    got = _refusal(lambda: cp.list_rule_types(regionFilter=over_max))
    assert got == (
        400,
        "ValidationException",
        "1 validation error detected: Value at 'regionFilter' failed to satisfy constraint: "
        "Member must have length less than or equal to 30",
    ), f"a 31-character regionFilter was answered {got!r}"

    # Legal neighbour: at exactly the maximum the length check passes and the value reaches the
    # Region lookup, which refuses it under a different message that names the value.
    status, code, message = _refusal(lambda: cp.list_rule_types(regionFilter=at_max))
    assert (status, code) == (400, "ValidationException"), (
        f"a 30-character regionFilter was answered {status} {code!r}: {message!r}"
    )
    assert at_max in message, (
        f"the refusal of a 30-character regionFilter does not name the value: {message!r}"
    )
    assert "length less than or equal to" not in message, (
        f"a 30-character regionFilter was refused on length: {message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
