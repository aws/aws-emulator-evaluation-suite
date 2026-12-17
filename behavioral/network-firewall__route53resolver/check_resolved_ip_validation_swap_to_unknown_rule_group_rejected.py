"""resolved-ip-validation-swap-to-unknown-rule-group-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "resolved-ip-validation-swap-to-unknown-rule-group-rejected"
GROUP = "resolved-ip-validation"
SERVICES = ["network-firewall", "route53resolver"]

#: A rule group swap and a policy delete both run asynchronously on the association.
_SWAP_DEADLINE_S = 420
_DELETE_DEADLINE_S = 600
_TAGS = [{"Key": "sim2real", "Value": CHECK}]
#: Fits the rule group id pattern but is never minted for a real group.
_ABSENT_GROUP_ID = "rslvr-frg-0000000000000000"
_REFUSAL = (
    "InvalidRequestException",
    "Given DNS firewall rule group does not exist or is inaccessible from account",
)


def _budget(ctx, ceiling_s: float) -> float:
    left = ctx.time_left()
    return ceiling_s if left is None else max(5.0, min(ceiling_s, left - 30.0))


def _expect_refusal(fn) -> tuple[str, str]:
    """Code and message of the refusal; an accepted call fails the check with its answer."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call should have been refused and returned {out!r}")


def _with_group(rule_group_id: str) -> dict:
    return {
        "StatelessDefaultActions": ["aws:forward_to_sfe"],
        "StatelessFragmentDefaultActions": ["aws:forward_to_sfe"],
        "Route53ResolvedIPValidation": {
            "Action": "REJECT",
            "DNSFirewallRuleGroupId": rule_group_id,
            "DNSExpiryExceptionPolicy": "DROP",
        },
    }


def _settled(nfw, name: str, budget_s: float) -> dict:
    """The DescribeFirewallPolicy answer once the policy reports ACTIVE."""
    deadline = time.monotonic() + budget_s
    while True:
        read = nfw.describe_firewall_policy(FirewallPolicyName=name)
        status = read["FirewallPolicyResponse"]["FirewallPolicyStatus"]
        if status == "ACTIVE":
            return read
        if time.monotonic() > deadline:
            raise AssertionError(f"policy still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _missing(nfw, name: str) -> bool:
    try:
        nfw.describe_firewall_policy(FirewallPolicyName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _delete_policy(nfw, name: str, budget_s: float) -> None:
    try:
        nfw.delete_firewall_policy(FirewallPolicyName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while not _missing(nfw, name):
        if time.monotonic() > deadline:
            raise AssertionError(f"policy remained {budget_s:.0f}s after its delete was accepted")
        time.sleep(2)


def _delete_group(nfw, r53, group_id: str, policy: str) -> None:
    """Remove a DNS Firewall rule group only after the policy that used it is gone."""
    if not _missing(nfw, policy):
        raise AssertionError("DNS Firewall rule group kept while its policy still exists")
    try:
        r53.delete_firewall_rule_group(FirewallRuleGroupId=group_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _new_group(ctx, nfw, r53, policy: str) -> str:
    made = r53.create_firewall_rule_group(
        Name=ctx.unique_name("sim2real-xsvc-rvs-frg-"),
        CreatorRequestId=ctx.unique_name("sim2real-xsvc-rvs-"),
        Tags=_TAGS,
    )["FirewallRuleGroup"]
    ctx.on_cleanup(lambda gid=made["Id"]: _delete_group(nfw, r53, gid, policy))
    assert re.fullmatch(r"rslvr-frg-[0-9a-f]+", made["Id"]), f"rule group id has shape {made['Id'][:10]!r}"
    return made["Id"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """Swapping a policy's DNS Firewall rule group to one that does not exist is refused and leaves
    the policy on its group; a swap to the check's second group settles ACTIVE on that group.

    Reference: https://docs.aws.amazon.com/network-firewall/latest/developerguide/route53-resolved-ip-validation-policy-setting.html
    """
    nfw = ctx.client("network-firewall")
    r53 = ctx.client("route53resolver")
    policy = ctx.unique_name("sim2real-xsvc-rvs-pol-")

    first = _new_group(ctx, nfw, r53, policy)
    second = _new_group(ctx, nfw, r53, policy)
    assert first != second, "two created DNS Firewall rule groups share one id"

    ctx.on_cleanup(lambda: _delete_policy(nfw, policy, 45))
    nfw.create_firewall_policy(FirewallPolicyName=policy, FirewallPolicy=_with_group(first), Tags=_TAGS)
    before = _settled(nfw, policy, _budget(ctx, _SWAP_DEADLINE_S))
    token = before["UpdateToken"]
    assert isinstance(token, str) and token, f"ACTIVE policy carries update token {token!r}"

    got = _expect_refusal(lambda: nfw.update_firewall_policy(
        FirewallPolicyName=policy, UpdateToken=token, FirewallPolicy=_with_group(_ABSENT_GROUP_ID),
    ))
    assert got == _REFUSAL, f"swapping to an unknown rule group answered {got!r}"
    after_refusal = _settled(nfw, policy, _budget(ctx, _SWAP_DEADLINE_S))
    kept = after_refusal["FirewallPolicy"]["Route53ResolvedIPValidation"]["DNSFirewallRuleGroupId"]
    assert kept == first, "the refused swap changed the policy's DNS Firewall rule group"
    assert after_refusal["UpdateToken"] == token, "the refused swap advanced the policy's update token"

    nfw.update_firewall_policy(
        FirewallPolicyName=policy, UpdateToken=token, FirewallPolicy=_with_group(second),
    )
    swapped = _settled(nfw, policy, _budget(ctx, _SWAP_DEADLINE_S))
    now = swapped["FirewallPolicy"]["Route53ResolvedIPValidation"]
    assert now == _with_group(second)["Route53ResolvedIPValidation"], (
        f"after the swap the policy holds {now!r}, expected the second group's settings"
    )
    assert swapped["UpdateToken"] != token, "an accepted swap left the update token unchanged"

    _delete_policy(nfw, policy, _budget(ctx, _DELETE_DEADLINE_S))
    assert _missing(nfw, policy), "the policy reads back after its delete settled"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
