"""resolved-ip-validation-bypass-ranges-over-100-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "resolved-ip-validation-bypass-ranges-over-100-rejected"
GROUP = "resolved-ip-validation"
SERVICES = ["network-firewall", "route53resolver"]

#: Deleting a policy that carries resolved IP validation takes minutes while the
#: DNS Firewall rule group association is torn down.
_DELETE_DEADLINE_S = 600
_ACTIVE_DEADLINE_S = 300
_NOT_FOUND_MESSAGE = "No object with the provided name or resource identifier was found"
_TAGS = [{"Key": "sim2real", "Value": CHECK}]
_LIMIT_MESSAGE = (
    "1 validation error detected: Value at "
    "'firewallPolicy.route53ResolvedIPValidation.bypassDestinationValidationIPRanges' "
    "failed to satisfy constraint: Member must have length less than or equal to 100"
)


def _wait_cap(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 30.0))


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success is itself a failure."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was accepted, expected a refusal: {got!r}")


def _policy_doc(rule_group_id: str, bypass: list[str]) -> dict:
    return {
        "StatelessDefaultActions": ["aws:forward_to_sfe"],
        "StatelessFragmentDefaultActions": ["aws:forward_to_sfe"],
        "Route53ResolvedIPValidation": {
            "Action": "ALERT",
            "DNSFirewallRuleGroupId": rule_group_id,
            "DNSExpiryExceptionPolicy": "CONTINUE",
            "BypassDestinationValidationIPRanges": [{"AddressDefinition": a} for a in bypass],
        },
    }


def _policy_gone(nfw, name: str) -> bool:
    try:
        nfw.describe_firewall_policy(FirewallPolicyName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _remove_policy(nfw, name: str, budget_s: float) -> None:
    """Delete the policy and wait until a read no longer finds it."""
    try:
        nfw.delete_firewall_policy(FirewallPolicyName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while not _policy_gone(nfw, name):
        if time.monotonic() > deadline:
            raise AssertionError(f"firewall policy still present {budget_s:.0f}s after its delete")
        time.sleep(2)


def _remove_rule_group(nfw, r53, group_id: str, policy_names: list[str]) -> None:
    """Delete the DNS Firewall rule group only once no policy of this check still exists."""
    for name in policy_names:
        if not _policy_gone(nfw, name):
            raise AssertionError("a policy referencing the DNS Firewall rule group still exists")
    try:
        r53.delete_firewall_rule_group(FirewallRuleGroupId=group_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A policy's resolved IP validation takes up to 100 bypass destination ranges: 100 are stored
    against the check's own DNS Firewall rule group, and 101 are refused with nothing created.

    Reference: https://docs.aws.amazon.com/network-firewall/latest/developerguide/route53-resolved-ip-validation-policy-setting.html
    """
    nfw = ctx.client("network-firewall")
    r53 = ctx.client("route53resolver")
    at_limit = ctx.unique_name("sim2real-xsvc-rv-ok-")
    over_limit = ctx.unique_name("sim2real-xsvc-rv-over-")
    policies = [at_limit, over_limit]

    group = r53.create_firewall_rule_group(
        Name=ctx.unique_name("sim2real-xsvc-rv-frg-"),
        CreatorRequestId=ctx.unique_name("sim2real-xsvc-rv-"),
        Tags=_TAGS,
    )["FirewallRuleGroup"]
    group_id = group["Id"]
    ctx.on_cleanup(lambda gid=group_id: _remove_rule_group(nfw, r53, gid, policies))
    assert group_id.startswith("rslvr-frg-"), f"rule group id has shape {group_id[:10]!r}"

    hundred = [f"198.51.100.{i}/32" for i in range(100)]
    one_more = hundred + ["203.0.113.9/32"]

    ctx.on_cleanup(lambda: _remove_policy(nfw, over_limit, 45))
    code, message = _refusal(lambda: nfw.create_firewall_policy(
        FirewallPolicyName=over_limit, FirewallPolicy=_policy_doc(group_id, one_more), Tags=_TAGS,
    ))
    assert (code, message) == ("ValidationException", _LIMIT_MESSAGE), (
        f"101 bypass ranges answered {(code, message)!r}"
    )
    assert _policy_gone(nfw, over_limit), "the refused policy is readable after the refusal"

    ctx.on_cleanup(lambda: _remove_policy(nfw, at_limit, 45))
    created = nfw.create_firewall_policy(
        FirewallPolicyName=at_limit, FirewallPolicy=_policy_doc(group_id, hundred), Tags=_TAGS,
    )["FirewallPolicyResponse"]
    assert created["FirewallPolicyName"] == at_limit, (
        f"create answered name {created['FirewallPolicyName']!r}"
    )

    deadline = time.monotonic() + _wait_cap(ctx, _ACTIVE_DEADLINE_S)
    while True:
        read = nfw.describe_firewall_policy(FirewallPolicyName=at_limit)
        status = read["FirewallPolicyResponse"]["FirewallPolicyStatus"]
        if status == "ACTIVE":
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"policy with 100 bypass ranges stayed {status!r}")
        time.sleep(2)
    stored = read["FirewallPolicy"].get("Route53ResolvedIPValidation")
    assert stored is not None, f"policy read back without resolved IP validation: {read['FirewallPolicy']!r}"
    assert stored["DNSFirewallRuleGroupId"] == group_id, (
        f"stored rule group id {stored['DNSFirewallRuleGroupId'][:10]!r}... is not the check's own"
    )
    ranges = [r["AddressDefinition"] for r in stored["BypassDestinationValidationIPRanges"]]
    assert sorted(ranges) == sorted(hundred), (
        f"stored {len(ranges)} bypass ranges, expected the 100 sent; extra {sorted(set(ranges) - set(hundred))!r}"
    )
    assert (stored["Action"], stored["DNSExpiryExceptionPolicy"]) == ("ALERT", "CONTINUE"), (
        f"stored action and expiry policy {(stored['Action'], stored['DNSExpiryExceptionPolicy'])!r}"
    )

    _remove_policy(nfw, at_limit, _wait_cap(ctx, _DELETE_DEADLINE_S))
    got = _refusal(lambda: nfw.describe_firewall_policy(FirewallPolicyName=at_limit))
    assert got == ("ResourceNotFoundException", _NOT_FOUND_MESSAGE), (
        f"reading the deleted policy answered {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
