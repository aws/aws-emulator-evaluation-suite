"""resolved-ip-validation-unknown-dns-rule-group-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "resolved-ip-validation-unknown-dns-rule-group-rejected"
GROUP = "resolved-ip-validation"
SERVICES = ["network-firewall", "route53resolver"]

#: Removing a policy with resolved IP validation waits on the rule group association teardown.
_DELETE_DEADLINE_S = 600
_ACTIVE_DEADLINE_S = 300
_TAGS = [{"Key": "sim2real", "Value": CHECK}]
#: Matches the rule group id pattern; no DNS Firewall rule group ever carries an all-zero id.
_NEVER_CREATED_ID = "rslvr-frg-0000000000000000"
_UNKNOWN_GROUP_MESSAGE = "Given DNS firewall rule group does not exist or is inaccessible from account"
_NOT_FOUND_MESSAGE = "No object with the provided name or resource identifier was found"


def _cap(ctx, wanted_s: float) -> float:
    left = ctx.time_left()
    return wanted_s if left is None else max(5.0, min(wanted_s, left - 30.0))


def _refused(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; raises when it is accepted instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {answer!r}")


def _document(rule_group_id: str) -> dict:
    return {
        "StatelessDefaultActions": ["aws:forward_to_sfe"],
        "StatelessFragmentDefaultActions": ["aws:forward_to_sfe"],
        "Route53ResolvedIPValidation": {
            "Action": "DROP",
            "DNSFirewallRuleGroupId": rule_group_id,
            "DNSExpiryExceptionPolicy": "REJECT",
            "SourceIPRanges": [{"AddressDefinition": "10.20.0.0/16"}],
        },
    }


def _absent(nfw, name: str) -> bool:
    try:
        nfw.describe_firewall_policy(FirewallPolicyName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _drop_policy(nfw, name: str, budget_s: float) -> None:
    """Delete ``name`` and wait until it no longer reads back."""
    try:
        nfw.delete_firewall_policy(FirewallPolicyName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while not _absent(nfw, name):
        if time.monotonic() > deadline:
            raise AssertionError(f"policy still readable {budget_s:.0f}s after DeleteFirewallPolicy")
        time.sleep(2)


def _drop_group(nfw, r53, group_id: str, names: list[str]) -> None:
    """Delete the rule group, refusing while any policy of this check is still present."""
    if not all(_absent(nfw, n) for n in names):
        raise AssertionError("rule group kept: a policy that may reference it is still present")
    try:
        r53.delete_firewall_rule_group(FirewallRuleGroupId=group_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Resolved IP validation must name a DNS Firewall rule group that exists in the account: an
    unknown id is refused and creates no policy, while the check's own group is accepted and stored.

    Reference: https://docs.aws.amazon.com/network-firewall/latest/developerguide/route53-resolved-ip-validation-policy-setting.html
    """
    nfw = ctx.client("network-firewall")
    r53 = ctx.client("route53resolver")
    refused_name = ctx.unique_name("sim2real-xsvc-rvu-bad-")
    accepted_name = ctx.unique_name("sim2real-xsvc-rvu-good-")
    names = [refused_name, accepted_name]

    ctx.on_cleanup(lambda: _drop_policy(nfw, refused_name, 45))
    got = _refused(lambda: nfw.create_firewall_policy(
        FirewallPolicyName=refused_name, FirewallPolicy=_document(_NEVER_CREATED_ID), Tags=_TAGS,
    ))
    assert got == ("InvalidRequestException", _UNKNOWN_GROUP_MESSAGE), (
        f"a policy naming an unknown DNS Firewall rule group answered {got!r}"
    )
    got = _refused(lambda: nfw.describe_firewall_policy(FirewallPolicyName=refused_name))
    assert got == ("ResourceNotFoundException", _NOT_FOUND_MESSAGE), (
        f"the refused policy reads back as {got!r}"
    )

    group = r53.create_firewall_rule_group(
        Name=ctx.unique_name("sim2real-xsvc-rvu-frg-"),
        CreatorRequestId=ctx.unique_name("sim2real-xsvc-rvu-"),
        Tags=_TAGS,
    )["FirewallRuleGroup"]
    group_id = group["Id"]
    ctx.on_cleanup(lambda gid=group_id: _drop_group(nfw, r53, gid, names))
    assert re.fullmatch(r"rslvr-frg-[0-9a-f]+", group_id), f"rule group id has shape {group_id[:10]!r}"

    ctx.on_cleanup(lambda: _drop_policy(nfw, accepted_name, 45))
    nfw.create_firewall_policy(
        FirewallPolicyName=accepted_name, FirewallPolicy=_document(group_id), Tags=_TAGS,
    )
    deadline = time.monotonic() + _cap(ctx, _ACTIVE_DEADLINE_S)
    while True:
        read = nfw.describe_firewall_policy(FirewallPolicyName=accepted_name)
        status = read["FirewallPolicyResponse"]["FirewallPolicyStatus"]
        if status == "ACTIVE":
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"policy naming the check's own rule group stayed {status!r}")
        time.sleep(2)
    stored = read["FirewallPolicy"].get("Route53ResolvedIPValidation")
    assert stored == _document(group_id)["Route53ResolvedIPValidation"], (
        f"stored resolved IP validation differs from what was sent: {stored!r}"
    )

    _drop_policy(nfw, accepted_name, _cap(ctx, _DELETE_DEADLINE_S))
    got = _refused(lambda: nfw.describe_firewall_policy(FirewallPolicyName=accepted_name))
    assert got == ("ResourceNotFoundException", _NOT_FOUND_MESSAGE), (
        f"the deleted policy reads back as {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
