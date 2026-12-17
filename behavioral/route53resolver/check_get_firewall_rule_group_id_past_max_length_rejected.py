"""get-firewall-rule-group-id-past-max-length-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'get-firewall-rule-group-id-past-max-length-rejected'
GROUP = 'validation'
SERVICES = ['route53resolver']

_ID_AT_LIMIT = "rslvr-frg-" + "0" * 54
_ID_PAST_LIMIT = _ID_AT_LIMIT + "0"
_TRACE = re.compile(r'Trace Id: "[^"]+"')


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), _TRACE.sub('Trace Id: "<trace>"', err.get("Message", ""))
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetFirewallRuleGroup refuses a 65-character FirewallRuleGroupId as too long, while an id of
    exactly 64 characters passes validation and is refused only because no such group exists.

    Reference: https://docs.aws.amazon.com/Route53/latest/APIReference/API_route53resolver_GetFirewallRuleGroup.html
    """
    rsv = ctx.client("route53resolver")

    got = _refusal(lambda: rsv.get_firewall_rule_group(FirewallRuleGroupId=_ID_PAST_LIMIT))
    assert got == (
        "ValidationException",
        f"1 validation error detected: Value '{_ID_PAST_LIMIT}' at 'firewallRuleGroupId' failed"
        " to satisfy constraint: Member must have length less than or equal to 64",
    ), f"a 65-character id was refused with {got!r}"

    got = _refusal(lambda: rsv.get_firewall_rule_group(FirewallRuleGroupId=_ID_AT_LIMIT))
    assert got == (
        "ResourceNotFoundException",
        f'[RSLVR-02025] Can’t find the resource with ID "{_ID_AT_LIMIT}".'
        ' Trace Id: "<trace>"',
    ), f"a 64-character id of no rule group was refused with {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
