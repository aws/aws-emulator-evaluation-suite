"""list-rule-types-owner-filter-outside-enum-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'list-rule-types-owner-filter-outside-enum-rejected'
GROUP = 'validation'
SERVICES = ['codepipeline']

_ENUM_REFUSAL = (
    400,
    "ValidationException",
    "1 validation error detected: Value at 'ruleOwnerFilter' failed to satisfy constraint: "
    "Member must satisfy enum value set: [AWS]",
)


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
    """ListRuleTypes accepts only AWS as ruleOwnerFilter: another owner and the lowercase spelling
    are refused against the enum, while AWS lists exactly the rule types an unfiltered call does.

    Reference: https://docs.aws.amazon.com/codepipeline/latest/APIReference/API_ListRuleTypes.html
    """
    cp = ctx.client("codepipeline")

    # Legal neighbour: the one listed enum value filters to AWS-owned rule types.
    unfiltered = _type_ids(cp.list_rule_types())
    owned = _type_ids(cp.list_rule_types(ruleOwnerFilter="AWS"))
    assert owned, "ListRuleTypes with ruleOwnerFilter AWS listed no rule types"
    not_aws = sorted(t for t in owned if t[0] != "AWS")
    assert not not_aws, f"the AWS owner filter listed rule types of another owner: {not_aws!r}"
    assert owned == unfiltered, (
        f"ruleOwnerFilter AWS listed {sorted(owned)!r}, "
        f"but the unfiltered listing was {sorted(unfiltered)!r}"
    )

    got = _refusal(lambda: cp.list_rule_types(ruleOwnerFilter="Custom"))
    assert got == _ENUM_REFUSAL, f"ruleOwnerFilter 'Custom' was answered {got!r}"

    # The enum is case-sensitive: the lowercase spelling of the listed value is outside it.
    got = _refusal(lambda: cp.list_rule_types(ruleOwnerFilter="aws"))
    assert got == _ENUM_REFUSAL, f"ruleOwnerFilter 'aws' was answered {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
