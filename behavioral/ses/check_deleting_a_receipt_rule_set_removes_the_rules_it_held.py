"""deleting-a-receipt-rule-set-removes-the-rules-it-held."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleting-a-receipt-rule-set-removes-the-rules-it-held"
GROUP = "receipt-rules"
SERVICES = ["ses"]


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _rule_names(ses, rule_set: str) -> list[str]:
    return [r["Name"] for r in ses.describe_receipt_rule_set(RuleSetName=rule_set)["Rules"]]


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """DeleteReceiptRuleSet takes the set's receipt rules with it: a set re-created under the same
    name starts empty, and DescribeReceiptRule on a former rule answers RuleDoesNotExist.

    Reference: https://docs.aws.amazon.com/ses/latest/APIReference/API_DeleteReceiptRuleSet.html
    """
    ses = ctx.client("ses")
    rule_set = ctx.unique_name("sim2real-rrs-")
    first = ctx.unique_name("sim2real-rule-a-")
    second = ctx.unique_name("sim2real-rule-b-")

    ses.create_receipt_rule_set(RuleSetName=rule_set)
    # Deleting an absent rule set succeeds, so this one cleanup covers both lives of the name.
    ctx.on_cleanup(lambda: ses.delete_receipt_rule_set(RuleSetName=rule_set))

    ses.create_receipt_rule(
        RuleSetName=rule_set,
        Rule={"Name": first, "Enabled": False, "ScanEnabled": False, "Actions": []},
    )
    ses.create_receipt_rule(
        RuleSetName=rule_set,
        After=first,
        Rule={"Name": second, "Enabled": False, "ScanEnabled": False, "Actions": []},
    )
    held = _rule_names(ses, rule_set)
    assert held == [first, second], f"the new rule set should hold both rules in order; got {held!r}"
    described = ses.describe_receipt_rule(RuleSetName=rule_set, RuleName=first)["Rule"]
    assert described["Name"] == first, f"DescribeReceiptRule named {described['Name']!r}"

    ses.delete_receipt_rule_set(RuleSetName=rule_set)

    gone_set = _refusal(lambda: ses.describe_receipt_rule(RuleSetName=rule_set, RuleName=first))
    assert gone_set == ("RuleSetDoesNotExist", f"Rule set does not exist: {rule_set}"), (
        f"reading a rule of the deleted set gave {gone_set!r}"
    )

    ses.create_receipt_rule_set(RuleSetName=rule_set)
    reborn = _rule_names(ses, rule_set)
    assert reborn == [], f"a set re-created under the deleted name must start empty; got {reborn!r}"
    for name in (first, second):
        gone_rule = _refusal(lambda n=name: ses.describe_receipt_rule(RuleSetName=rule_set,
                                                                      RuleName=n))
        assert gone_rule == ("RuleDoesNotExist", f"Rule does not exist: {name}"), (
            f"a rule of the deleted set read back from the re-created set as {gone_rule!r}"
        )

    # The freed rule name is usable again in the new set.
    ses.create_receipt_rule(
        RuleSetName=rule_set,
        Rule={"Name": first, "Enabled": False, "ScanEnabled": False, "Actions": []},
    )
    again = _rule_names(ses, rule_set)
    assert again == [first], f"the re-created set should hold only the new rule; got {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
