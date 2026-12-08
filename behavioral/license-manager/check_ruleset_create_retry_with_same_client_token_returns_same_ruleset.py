"""ruleset-create-retry-with-same-client-token-returns-same-ruleset."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ruleset-create-retry-with-same-client-token-returns-same-ruleset"
GROUP = "asset-rulesets"
SERVICES = ["license-manager"]

_RULES = [
    {
        "RuleStatement": {
            "LicenseConfigurationRuleStatement": {
                "MatchingRuleStatement": {
                    "KeyToMatch": "AccountId",
                    "Constraint": "NotEquals",
                    "ValueToMatch": ["000000000000"],
                }
            }
        }
    }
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


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Repeating a ruleset create with the same client token returns the first ruleset's ARN
    and stores one ruleset; a fresh token with the same request creates a second one.
    """
    lm = ctx.client("license-manager")
    name = ctx.unique_name("sim2real-behav-lm-idem-")
    token = str(uuid.uuid4())
    request = {"Name": name, "Description": "license configurations of other accounts",
               "Rules": _RULES, "Tags": [{"Key": "sim2real", "Value": CHECK}]}

    first = lm.create_license_asset_ruleset(ClientToken=token, **request)["LicenseAssetRulesetArn"]
    ctx.on_cleanup(_ignoring(
        lambda a=first: lm.delete_license_asset_ruleset(LicenseAssetRulesetArn=a),
        "ValidationException",
    ))
    again = lm.create_license_asset_ruleset(ClientToken=token, **request)["LicenseAssetRulesetArn"]
    if again != first:
        ctx.on_cleanup(_ignoring(
            lambda a=again: lm.delete_license_asset_ruleset(LicenseAssetRulesetArn=a),
            "ValidationException",
        ))
    assert again == first, "a retried create with the same client token returned a different ARN"

    listed = [r["LicenseAssetRulesetArn"] for r in _named(lm, name)]
    assert listed == [first], f"after a retried create the name filter listed {len(listed)} ruleset(s)"

    other = lm.create_license_asset_ruleset(ClientToken=str(uuid.uuid4()), **request)[
        "LicenseAssetRulesetArn"]
    ctx.on_cleanup(_ignoring(
        lambda a=other: lm.delete_license_asset_ruleset(LicenseAssetRulesetArn=a),
        "ValidationException",
    ))
    assert other != first, "a create with a new client token returned the existing ruleset's ARN"
    listed = sorted(r["LicenseAssetRulesetArn"] for r in _named(lm, name))
    assert listed == sorted([first, other]), (
        f"with two tokens used the name filter listed {len(listed)} ruleset(s), expected 2"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
