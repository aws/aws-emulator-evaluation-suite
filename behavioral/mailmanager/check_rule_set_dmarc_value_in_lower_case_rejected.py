"""rule-set-dmarc-value-in-lower-case-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rule-set-dmarc-value-in-lower-case-rejected"
GROUP = "validation"
SERVICES = ["mailmanager"]

_REFUSED_MESSAGE = (
    "1 validation error detected: Value at 'rules.1.member.unless.1.member.dmarcExpression.values'"
    " failed to satisfy constraint: Member must satisfy constraint: [Member must satisfy enum"
    " value set: [QUARANTINE, NONE, REJECT]]"
)

_ACCEPTED = ["NONE", "QUARANTINE", "REJECT"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the rule set's not-found code."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _rules(values: list[str]) -> list:
    """One rule that drops mail unless the sender domain's DMARC policy is one of ``values``."""
    return [{
        "Name": "dmarc-gate",
        "Unless": [{"DmarcExpression": {"Operator": "EQUALS", "Values": values}}],
        "Actions": [{"Drop": {}}],
    }]


def _rule_set_names(mm) -> set[str]:
    """Every rule set name the account lists, paged to the end."""
    names: set[str] = set()
    kwargs: dict = {}
    while True:
        page = mm.list_rule_sets(**kwargs)
        names.update(r["RuleSetName"] for r in page["RuleSets"])
        token = page.get("NextToken")
        if not token:
            return names
        kwargs = {"NextToken": token}


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A DMARC condition stores the policy values NONE, QUARANTINE and REJECT as sent, while the
    lower-case "reject" is refused with a ValidationException and stores nothing.

    Reference: https://docs.aws.amazon.com/sesmailmanager/latest/APIReference/API_RuleDmarcExpression.html
    """
    mm = ctx.client("mailmanager")
    tag = [{"Key": "sim2real", "Value": CHECK}]
    good_name = ctx.unique_name("sim2real-behav-mm-dmarc-ok-")
    bad_name = ctx.unique_name("sim2real-behav-mm-dmarc-lc-")

    good = mm.create_rule_set(RuleSetName=good_name, Rules=_rules(_ACCEPTED),
                              Tags=tag)["RuleSetId"]
    ctx.on_cleanup(_teardown(lambda r=good: mm.delete_rule_set(RuleSetId=r),
                             "ResourceNotFoundException"))
    stored = mm.get_rule_set(RuleSetId=good)["Rules"]
    unless = stored[0]["Unless"][0]["DmarcExpression"]
    # The model leaves the order of a stored value list open, so the values compare as a list sorted.
    assert {**unless, "Values": sorted(unless["Values"])} == {
        "Operator": "EQUALS", "Values": sorted(_ACCEPTED)}, (
        f"the stored DMARC condition read back as {unless!r}"
    )

    try:
        accepted = mm.create_rule_set(RuleSetName=bad_name, Rules=_rules(["reject"]), Tags=tag)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        rid = accepted["RuleSetId"]
        ctx.on_cleanup(_teardown(lambda r=rid: mm.delete_rule_set(RuleSetId=r),
                                 "ResourceNotFoundException"))
        raise AssertionError(f"a lower-case DMARC value was accepted as rule set {rid!r}")
    assert got == ("ValidationException", _REFUSED_MESSAGE), f"the refusal was {got!r}"

    # A new rule set reaches the listing shortly after it is created: poll until it shows.
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 30.0)))
    names = _rule_set_names(mm)
    while good_name not in names:
        if time.monotonic() > deadline:
            raise AssertionError("the accepted rule set never appeared in ListRuleSets")
        time.sleep(2)
        names = _rule_set_names(mm)
    assert bad_name not in names, "the refused rule set appears in ListRuleSets"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
