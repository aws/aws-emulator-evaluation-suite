"""waf-policy-at-a-taken-priority-rejected."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "waf-policy-at-a-taken-priority-rejected"
GROUP = "policy-priority"
SERVICES = ["network-security-manager"]

# Where the check looks for two consecutive priorities no policy in the account holds.
_SEARCH_FROM = 7301


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _rejection(fn) -> tuple[str, str]:
    """The code and message ``fn`` fails with; success raises, quoting what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request should have been refused, yet returned {got!r}")


def _default_action_rule(ctx, nsm, action: str) -> str:
    arn = nsm.create_rule(
        ruleName=ctx.unique_name(f"sim2real-xsvc-nsm-{action.lower()}-"),
        firewallType="WAF",
        ruleType="CONFIGURATION",
        configuration={"DefaultAction": {action: {}}},
        isPublished=True,
        tags={"sim2real": CHECK},
    )["ruleArn"]
    ctx.on_cleanup(
        _teardown(lambda: nsm.delete_rule(ruleIdentifier=arn), "ResourceNotFoundException")
    )
    return arn


def _policy(nsm, name: str, priority: int, rule_arn: str) -> dict:
    return nsm.create_policy(
        policyName=name,
        priority=priority,
        firewallType="WAF",
        associatedTemplateAndRuleList=[{"ruleIdentifier": rule_arn}],
        policyConfiguration={
            "remediationEnabled": False,
            "resourcesCleanUp": True,
            "wafConfig": {
                "existingCustomerWebACLResolution": "NO_REMEDIATION",
                "conflictResolution": "MERGE_WHERE_APPLICABLE",
            },
        },
        isPublished=True,
        tags={"sim2real": CHECK},
    )


def _free_pair(held: set[int]) -> tuple[int, int]:
    """The lowest two consecutive priorities from the search start that no listed policy holds."""
    p = _SEARCH_FROM
    while p in held or p + 1 in held:
        p += 1
    return p, p + 1


def _policy_names(nsm) -> dict[str, int]:
    out: dict[str, int] = {}
    kwargs: dict = {}
    while True:
        page = nsm.list_policies(**kwargs)
        for p in page["policies"]:
            out[p["policyName"]] = p["priority"]
        token = page.get("nextToken")
        if not token:
            return out
        kwargs["nextToken"] = token


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """Policy priorities are unique in an account: a second WAF policy is refused at a priority
    another policy holds, and accepted with its own rule at the next free priority.

    Reference: https://docs.aws.amazon.com/network-security-manager/latest/devguide/concepts.html
    """
    nsm = ctx.client("network-security-manager")
    taken, free = _free_pair(set(_policy_names(nsm).values()))
    allow_rule = _default_action_rule(ctx, nsm, "Allow")
    block_rule = _default_action_rule(ctx, nsm, "Block")

    first_name = ctx.unique_name("sim2real-xsvc-nsm-allow-pol-")
    first_arn = _policy(nsm, first_name, taken, allow_rule)["policyArn"]
    ctx.on_cleanup(
        _teardown(lambda: nsm.delete_policy(policyIdentifier=first_arn), "ResourceNotFoundException")
    )

    second_name = ctx.unique_name("sim2real-xsvc-nsm-block-pol-")

    def _clash():
        made = _policy(nsm, second_name, taken, block_rule)
        stray = made["policyArn"]
        ctx.on_cleanup(
            _teardown(
                lambda: nsm.delete_policy(policyIdentifier=stray), "ResourceNotFoundException"
            )
        )
        return made

    code, message = _rejection(_clash)
    assert code == "ConflictException", (
        f"a second policy at a taken priority gave {code!r}: {message!r}"
    )
    expected = f"Priority {taken} is already used by another policy in account {ctx.account}"
    assert message == expected, f"refusal message was {message!r}, expected {expected!r}"
    listed = _policy_names(nsm)
    for _ in range(15):
        if listed.get(first_name) == taken:
            break
        time.sleep(2)
        listed = _policy_names(nsm)
    assert listed.get(first_name) == taken, (
        f"the holding policy should list at priority {taken}, got {listed.get(first_name)!r}"
    )
    assert second_name not in listed, f"the refused policy is listed with {listed[second_name]!r}"

    second = _policy(nsm, second_name, free, block_rule)
    second_arn = second["policyArn"]
    ctx.on_cleanup(
        _teardown(lambda: nsm.delete_policy(policyIdentifier=second_arn), "ResourceNotFoundException")
    )
    assert second["priority"] == free, f"the accepted policy reports priority {second['priority']!r}"
    got = nsm.get_policy(policyIdentifier=first_arn)
    assert got["priority"] == taken, f"the first policy now reports priority {got['priority']!r}"
    own = nsm.get_policy(policyIdentifier=second_arn)["associatedTemplateAndRuleList"]
    assert own == [{"ruleArn": block_rule}], (
        f"the accepted policy read back associations {own!r}, not its one Block rule"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
