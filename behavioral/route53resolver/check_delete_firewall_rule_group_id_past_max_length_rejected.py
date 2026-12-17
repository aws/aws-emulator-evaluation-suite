"""delete-firewall-rule-group-id-past-max-length-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'delete-firewall-rule-group-id-past-max-length-rejected'
GROUP = 'validation'
SERVICES = ['route53resolver']

_LIMIT = 64
_TRACE_ID = re.compile(r'Trace Id: "[^"]+"')


def _made_up_group_id(length: int) -> str:
    """A rule group id of ``length`` characters in the service's own id form, held by no group."""
    return "rslvr-frg-" + "f" * (length - len("rslvr-frg-"))


def _refused(call) -> tuple[str, str]:
    """Code and trace-masked message of the refusal; raises when the call is accepted."""
    try:
        answer = call()
    except ClientError as exc:
        error = exc.response["Error"]
        message = _TRACE_ID.sub('Trace Id: "<trace>"', error.get("Message", ""))
        return error.get("Code", ""), message
    raise AssertionError(f"the call was accepted where a refusal was expected: {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteFirewallRuleGroup refuses a FirewallRuleGroupId one character past its 64-character
    limit with a length validation error; an id at the limit reaches the lookup and is not found.

    Reference: https://docs.aws.amazon.com/Route53/latest/APIReference/API_route53resolver_DeleteFirewallRuleGroup.html
    """
    resolver = ctx.client("route53resolver")
    too_long = _made_up_group_id(_LIMIT + 1)
    at_limit = _made_up_group_id(_LIMIT)

    outcome = _refused(lambda: resolver.delete_firewall_rule_group(FirewallRuleGroupId=too_long))
    assert outcome == (
        "ValidationException",
        f"1 validation error detected: Value '{too_long}' at 'firewallRuleGroupId' failed to"
        f" satisfy constraint: Member must have length less than or equal to {_LIMIT}",
    ), f"deleting by a {len(too_long)}-character id gave {outcome!r}"

    outcome = _refused(lambda: resolver.delete_firewall_rule_group(FirewallRuleGroupId=at_limit))
    assert outcome == (
        "ResourceNotFoundException",
        f'[RSLVR-02025] Can’t find the resource with ID "{at_limit}". Trace Id: "<trace>"',
    ), f"deleting by a {len(at_limit)}-character id that names no group gave {outcome!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
