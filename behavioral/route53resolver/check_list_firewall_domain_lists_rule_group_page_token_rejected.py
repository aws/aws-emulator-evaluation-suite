"""list-firewall-domain-lists-rule-group-page-token-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-firewall-domain-lists-rule-group-page-token-rejected"
GROUP = "pagination"
SERVICES = ["route53resolver"]

_GROUP_ID = re.compile(r"rslvr-frg-[0-9a-f]+")
_TRACE = re.compile(r'"[^"]+"')


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _failure(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A NextToken that ListFirewallRuleGroups issued pages that listing on, but ListFirewallDomainLists
    refuses it with ValidationException: a page token is bound to the listing that issued it.

    Reference: https://docs.aws.amazon.com/Route53/latest/APIReference/API_route53resolver_ListFirewallDomainLists.html
    """
    rsv = ctx.client("route53resolver")
    for n in range(2):
        grp = rsv.create_firewall_rule_group(
            CreatorRequestId=ctx.unique_name(f"sim2real-tok-frg{n}-req-"),
            Name=ctx.unique_name(f"sim2real-tok-frg{n}-"),
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["FirewallRuleGroup"]
        ctx.on_cleanup(_teardown(
            lambda i=grp["Id"]: rsv.delete_firewall_rule_group(FirewallRuleGroupId=i),
            "ResourceNotFoundException",
        ))
        assert _GROUP_ID.fullmatch(grp["Id"]), f"rule group id has an unexpected form: {grp['Id']!r}"

    # New groups may take a moment to list; poll until the first page offers a NextToken.
    deadline = time.monotonic() + 60
    while True:
        first = rsv.list_firewall_rule_groups(MaxResults=1)
        token = first.get("NextToken")
        if token or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert len(first["FirewallRuleGroups"]) == 1, (
        f"a MaxResults=1 page of at least 2 rule groups held {len(first['FirewallRuleGroups'])}"
    )
    assert isinstance(token, str) and token, f"that page carried no NextToken: {token!r}"

    # The token is good where it was issued: the next rule-group page follows it.
    second = rsv.list_firewall_rule_groups(MaxResults=1, NextToken=token)
    assert len(second["FirewallRuleGroups"]) == 1, (
        f"the issued token led to a page of {len(second['FirewallRuleGroups'])} rule groups"
    )
    assert second["FirewallRuleGroups"][0]["Id"] != first["FirewallRuleGroups"][0]["Id"], (
        "the issued token returned the first page's rule group again"
    )

    code, msg = _failure(lambda: rsv.list_firewall_domain_lists(MaxResults=1, NextToken=token))
    # The message closes with a per-request trace id that no call returns separately.
    body, _, trace = msg.partition(" Trace Id: ")
    assert (code, body) == (
        "ValidationException",
        "[RSLVR-02009] The NextToken included in the request isn’t valid. Delete it, and try again.",
    ), f"ListFirewallDomainLists given a rule-group page token answered {(code, msg)!r}"
    assert _TRACE.fullmatch(trace), f"the refusal's trace id suffix has an unexpected form: {trace!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
