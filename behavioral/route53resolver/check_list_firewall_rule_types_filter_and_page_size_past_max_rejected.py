"""list-firewall-rule-types-filter-and-page-size-past-max-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'list-firewall-rule-types-filter-and-page-size-past-max-rejected'
GROUP = 'validation'
SERVICES = ['route53resolver']

_SUPPORTED = "FirewallAdvancedContentCategory"


def _failure(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a successful answer is an assertion failure."""
    try:
        body = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code", ""), exc.response["Error"].get("Message", "")
    raise AssertionError(f"request accepted, expected a validation error: {body!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListFirewallRuleTypes refuses a RuleType of 129 characters and MaxResults 101, each one past
    its maximum; a 128-character RuleType matches no variant and MaxResults 100 lists only the
    filtered variant.
    """
    rsv = ctx.client("route53resolver")
    long_type = _SUPPORTED + "z" * (129 - len(_SUPPORTED))
    limit_type = long_type[:128]

    got = _failure(lambda: rsv.list_firewall_rule_types(RuleType=long_type))
    assert got == (
        "ValidationException",
        f"1 validation error detected: Value '{long_type}' at 'ruleType' failed to satisfy"
        " constraint: Member must have length less than or equal to 128",
    ), f"a 129-character RuleType gave {got!r}"

    at_limit = rsv.list_firewall_rule_types(RuleType=limit_type)
    assert at_limit.get("FirewallRuleTypes") == [], (
        f"a 128-character RuleType naming no variant listed {at_limit.get('FirewallRuleTypes')!r}"
    )

    got = _failure(lambda: rsv.list_firewall_rule_types(MaxResults=101))
    assert got == (
        "ValidationException",
        "1 validation error detected: Value '101' at 'maxResults' failed to satisfy constraint:"
        " Member must have value less than or equal to 100",
    ), f"MaxResults 101 gave {got!r}"

    page = rsv.list_firewall_rule_types(RuleType=_SUPPORTED, MaxResults=100)
    rows = page.get("FirewallRuleTypes", [])
    assert 0 < len(rows) <= 100, f"MaxResults 100 with a supported filter listed {len(rows)} rows"
    off_filter = sorted({r.get("RuleType") for r in rows} - {_SUPPORTED})
    assert not off_filter, f"the {_SUPPORTED} filter also listed variants {off_filter!r}"
    blank = [r for r in rows if not r.get("Value")]
    assert not blank, f"listed variants carry no Value: {blank!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
