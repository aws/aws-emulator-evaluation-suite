"""list-firewall-rule-types-rule-type-over-128-characters-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-firewall-rule-types-rule-type-over-128-characters-rejected"
GROUP = "validation"
SERVICES = ["route53resolver"]

_SUPPORTED = "DnsThreatProtection"
_BOUND = 128


def _all_types(r53r, rule_type):
    """Every FirewallRuleTypes entry across the pages of one RuleType filter."""
    found, token = [], None
    for _ in range(50):
        kwargs = {"RuleType": rule_type, "MaxResults": 10}
        if token:
            kwargs["NextToken"] = token
        page = r53r.list_firewall_rule_types(**kwargs)
        found.extend(page["FirewallRuleTypes"])
        token = page.get("NextToken")
        if not token:
            return found
    raise AssertionError(f"RuleType {rule_type!r} still paging after 50 pages")


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises, naming the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call answered {answer!r}")


@tags("axis:rejection", "cap:c1", "cap:c5", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListFirewallRuleTypes takes a RuleType filter of up to 128 characters and refuses 129.

    A supported type lists only its own definitions; an unknown 128-character value lists none.
    """
    r53r = ctx.client("route53resolver")

    supported = _all_types(r53r, _SUPPORTED)
    kinds = sorted({t["RuleType"] for t in supported})
    assert supported and kinds == [_SUPPORTED], (
        f"filter {_SUPPORTED!r} listed {len(supported)} definition(s) of types {kinds!r}"
    )
    values = [t["Value"] for t in supported]
    assert len(values) == len(set(values)), f"a definition was listed twice across pages: {values!r}"

    at_bound = (_SUPPORTED + "x" * _BOUND)[:_BOUND]
    unmatched = _all_types(r53r, at_bound)
    assert unmatched == [], (
        f"a {len(at_bound)}-character RuleType matched {len(unmatched)} definition(s): {unmatched!r}"
    )

    over = (_SUPPORTED + "x" * _BOUND)[: _BOUND + 1]
    got = _refusal(lambda: r53r.list_firewall_rule_types(RuleType=over))
    want = (
        "ValidationException",
        f"1 validation error detected: Value '{over}' at 'ruleType' failed to satisfy constraint: "
        f"Member must have length less than or equal to {_BOUND}",
    )
    assert got == want, f"a {len(over)}-character RuleType gave {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
