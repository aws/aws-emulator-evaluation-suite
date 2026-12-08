"""insight-rule-apply-on-transformed-logs-read-back."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "insight-rule-apply-on-transformed-logs-read-back"
GROUP = "insight-rules"
SERVICES = ["cloudwatch"]


def _delete_rule(cw, name: str) -> None:
    """Delete one rule; a reported failure raises unless the rule is already gone."""
    failures = cw.delete_insight_rules(RuleNames=[name])["Failures"]
    if failures and name in _rules(cw, {name}):
        raise AssertionError(f"deleting insight rule {name!r} failed: {failures!r}")


def _definition(log_group: str) -> str:
    return json.dumps(
        {
            "Schema": {"Name": "CloudWatchLogRule", "Version": 1},
            "LogGroupNames": [log_group],
            "LogFormat": "JSON",
            "Contribution": {"Keys": ["$.route"], "Filters": []},
            "AggregateOn": "Count",
        }
    )


def _rules(cw, names: set) -> dict:
    out = {}
    kwargs = {"MaxResults": 500}
    while True:
        page = cw.describe_insight_rules(**kwargs)
        for rule in page["InsightRules"]:
            if rule["Name"] in names:
                out[rule["Name"]] = rule
        if not page.get("NextToken"):
            return out
        kwargs["NextToken"] = page["NextToken"]


def _await(cw, names: set, ready, what: str) -> dict:
    deadline = time.monotonic() + 60
    rules = _rules(cw, names)
    while not ready(rules):
        assert time.monotonic() < deadline, f"{what}; DescribeInsightRules showed {rules!r}"
        time.sleep(2)
        rules = _rules(cw, names)
    return rules


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:representation",
    "plane:control",
    "resource:account-singleton:cloudwatch-insight-rule-quota",
)
def run(ctx) -> None:
    """DescribeInsightRules returns ApplyOnTransformedLogs as PutInsightRule set it: true where the
    put sent true, false where it was omitted, and false after a re-put of the same rule sends false.
    """
    cw = ctx.client("cloudwatch")
    log_group = ctx.unique_name("/sim2real/transformed-")
    on_rule = ctx.unique_name("sim2real-ci-xform-on-")
    off_rule = ctx.unique_name("sim2real-ci-xform-def-")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    cw.put_insight_rule(
        RuleName=on_rule, RuleDefinition=_definition(log_group), ApplyOnTransformedLogs=True,
        Tags=tag,
    )
    ctx.on_cleanup(lambda: _delete_rule(cw, on_rule))
    cw.put_insight_rule(RuleName=off_rule, RuleDefinition=_definition(log_group), Tags=tag)
    ctx.on_cleanup(lambda: _delete_rule(cw, off_rule))

    names = {on_rule, off_rule}
    rules = _await(cw, names, lambda r: set(r) == names, "both rules never listed")
    assert rules[on_rule]["ApplyOnTransformedLogs"] is True, (
        f"the rule put with ApplyOnTransformedLogs=true read back {rules[on_rule]!r}"
    )
    assert rules[off_rule]["ApplyOnTransformedLogs"] is False, (
        f"the rule put without ApplyOnTransformedLogs read back {rules[off_rule]!r}"
    )
    assert json.loads(rules[on_rule]["Definition"]) == json.loads(_definition(log_group)), (
        f"the rule definition read back as {rules[on_rule]['Definition']!r}"
    )
    assert rules[on_rule]["State"] == "ENABLED", f"the new rule's State is {rules[on_rule]['State']!r}"

    cw.put_insight_rule(
        RuleName=on_rule, RuleDefinition=_definition(log_group), ApplyOnTransformedLogs=False,
        Tags=tag,
    )
    after = _await(
        cw, {on_rule}, lambda r: r.get(on_rule, {}).get("ApplyOnTransformedLogs") is False,
        "the re-put with ApplyOnTransformedLogs=false never read back false",
    )
    assert after[on_rule]["ApplyOnTransformedLogs"] is False, f"re-put rule read back {after[on_rule]!r}"

    gone = cw.delete_insight_rules(RuleNames=[on_rule, off_rule])
    assert gone["Failures"] == [], f"deleting both rules reported failures {gone['Failures']!r}"
    left = _await(cw, names, lambda r: not r, "deleted rules still listed")
    assert left == {}, f"rules still listed after delete: {sorted(left)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
