"""ruleset-with-more-than-five-rules-rejected."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ruleset-with-more-than-five-rules-rejected"
GROUP = "asset-rulesets"
SERVICES = ["license-manager"]

_TYPES = ["t3.nano", "t3.micro", "t3.small", "t3.medium", "t3.large", "t3.xlarge"]


def _rules(count: int) -> list[dict]:
    """``count`` instance rules, each matching one instance type."""
    return [
        {
            "RuleStatement": {
                "InstanceRuleStatement": {
                    "MatchingRuleStatement": {
                        "KeyToMatch": "InstanceType",
                        "Constraint": "Equals",
                        "ValueToMatch": [itype],
                    }
                }
            }
        }
        for itype in _TYPES[:count]
    ]


def _ignoring(undo, *gone_codes: str):
    """Run ``undo``; only the named codes mean the resource is already gone, anything else raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone_codes:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _named(lm, name: str) -> list[dict]:
    """Every ruleset the Name filter returns for ``name``, across all pages."""
    found, token = [], None
    while True:
        kwargs = {"Filters": [{"Name": "Name", "Values": [name]}]}
        if token:
            kwargs["NextToken"] = token
        page = lm.list_license_asset_rulesets(**kwargs)
        found.extend(page.get("LicenseAssetRulesets", []))
        token = page.get("NextToken")
        if not token:
            return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A ruleset holds at most five rules: five are stored and read back in order, while a request
    with six is refused and creates no ruleset under its name.

    Reference: https://docs.aws.amazon.com/license-manager/latest/userguide/working-with-license-asset-rulesets.html
    """
    lm = ctx.client("license-manager")
    tag = [{"Key": "sim2real", "Value": CHECK}]
    at_limit = ctx.unique_name("sim2real-behav-lm-five-")
    over_limit = ctx.unique_name("sim2real-behav-lm-six-")

    arn = lm.create_license_asset_ruleset(
        Name=at_limit, Rules=_rules(5), Tags=tag, ClientToken=str(uuid.uuid4()),
    )["LicenseAssetRulesetArn"]
    ctx.on_cleanup(_ignoring(
        lambda a=arn: lm.delete_license_asset_ruleset(LicenseAssetRulesetArn=a),
        "ValidationException",
    ))
    stored = lm.get_license_asset_ruleset(LicenseAssetRulesetArn=arn)["LicenseAssetRuleset"]
    types = [
        r["RuleStatement"]["InstanceRuleStatement"]["MatchingRuleStatement"]["ValueToMatch"]
        for r in stored["Rules"]
    ]
    assert types == [[t] for t in _TYPES[:5]], f"a five-rule ruleset read back rules {types!r}"

    def _six():
        made = lm.create_license_asset_ruleset(
            Name=over_limit, Rules=_rules(6), Tags=tag, ClientToken=str(uuid.uuid4()),
        )
        ctx.on_cleanup(_ignoring(
            lambda a=made["LicenseAssetRulesetArn"]: lm.delete_license_asset_ruleset(
                LicenseAssetRulesetArn=a),
            "ValidationException",
        ))
        return made

    got = _refusal(_six)
    assert got == (
        "ValidationException", "LicenseAssetRuleset cannot have more than 5 rules",
    ), f"a six-rule ruleset gave {got!r}"

    leaked = [r["LicenseAssetRulesetArn"] for r in _named(lm, over_limit)]
    assert leaked == [], f"the refused six-rule request left {len(leaked)} ruleset(s) under its name"
    listed = [r["LicenseAssetRulesetArn"] for r in _named(lm, at_limit)]
    assert listed == [arn], f"the five-rule ruleset's name filter listed {len(listed)} ruleset(s)"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
