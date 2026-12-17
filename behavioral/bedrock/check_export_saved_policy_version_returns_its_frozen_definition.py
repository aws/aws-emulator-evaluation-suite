"""export-saved-policy-version-returns-its-frozen-definition."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "export-saved-policy-version-returns-its-frozen-definition"
GROUP = "versioning"
SERVICES = ["bedrock"]

_SEASON_TYPE = {
    "name": "Season",
    "description": "The season of the year a booking falls in.",
    "values": [
        {"value": "WINTER", "description": "December through February."},
        {"value": "SUMMER", "description": "June through August."},
    ],
}
_SAVED_VARIABLES = [
    {"name": "bookingSeason", "type": "Season", "description": "Season the booking falls in."},
    {"name": "hasHeating", "type": "BOOL", "description": "Whether the cabin has heating."},
]
_SAVED_RULES = [
    {
        "id": "A1B2C3D4E5F6",
        "expression": "(=> (= bookingSeason WINTER) hasHeating)",
        "alternateExpression": "A winter booking requires a heated cabin.",
    }
]


def _by(items, key):
    return {item[key]: item for item in items}


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Exporting a saved policy version returns that version's custom types, variables and
    rules unchanged after the working draft is edited, while exporting the draft returns the edit.
    """
    bedrock = ctx.client("bedrock")
    saved = {"version": "1.0", "types": [_SEASON_TYPE], "variables": _SAVED_VARIABLES,
             "rules": _SAVED_RULES}
    created = bedrock.create_automated_reasoning_policy(
        name=ctx.unique_name("sim2real-arexport-"),
        policyDefinition=saved,
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    draft_arn = created["policyArn"]
    ctx.on_cleanup(lambda arn=draft_arn: _delete_policy(bedrock, arn))
    policy_prefix = f"arn:aws:bedrock:{ctx.region}:{ctx.account}:automated-reasoning-policy/"
    assert re.fullmatch(re.escape(policy_prefix) + r"[a-z0-9]{12}", draft_arn), (
        f"policyArn has the form {draft_arn.replace(ctx.account, '<account>')!r}, expected the "
        "caller's automated-reasoning-policy ARN ending in a 12-character id"
    )

    version = bedrock.create_automated_reasoning_policy_version(
        policyArn=draft_arn, lastUpdatedDefinitionHash=created["definitionHash"]
    )
    version_arn = version["policyArn"]
    assert re.fullmatch(r"[1-9][0-9]*", version["version"]), (
        f"the first saved version is numbered {version['version']!r}, expected a positive integer"
    )
    assert version_arn == f"{draft_arn}:{version['version']}", (
        f"version {version['version']!r} has ARN suffix {version_arn[len(draft_arn):]!r}, "
        "expected ':' followed by the version number"
    )

    edited_type = dict(_SEASON_TYPE, values=_SEASON_TYPE["values"]
                       + [{"value": "AUTUMN", "description": "September through November."}])
    edited_rules = _SAVED_RULES + [{
        "id": "F6E5D4C3B2A1",
        "expression": "(=> (= bookingSeason SUMMER) (not hasHeating))",
        "alternateExpression": "A summer booking never uses a heated cabin.",
    }]
    bedrock.update_automated_reasoning_policy(
        policyArn=draft_arn,
        policyDefinition={"version": "1.0", "types": [edited_type],
                          "variables": _SAVED_VARIABLES, "rules": edited_rules},
    )

    frozen = bedrock.export_automated_reasoning_policy_version(policyArn=version_arn)[
        "policyDefinition"]
    frozen_types = _by(frozen["types"], "name")
    assert set(frozen_types) == {"Season"}, f"saved version exports types {sorted(frozen_types)!r}"
    frozen_values = [v["value"] for v in frozen_types["Season"]["values"]]
    assert sorted(frozen_values) == ["SUMMER", "WINTER"], (
        f"saved version's Season type exports values {frozen_values!r}, expected WINTER and SUMMER"
    )
    frozen_vars = {n: v["type"] for n, v in _by(frozen["variables"], "name").items()}
    assert frozen_vars == {"bookingSeason": "Season", "hasHeating": "BOOL"}, (
        f"saved version exports variables {frozen_vars!r}"
    )
    frozen_rules = {r["id"]: r["expression"] for r in frozen["rules"]}
    assert frozen_rules == {r["id"]: r["expression"] for r in _SAVED_RULES}, (
        f"saved version exports rules {frozen_rules!r}, expected only the rule saved with it"
    )

    draft = bedrock.export_automated_reasoning_policy_version(policyArn=draft_arn)[
        "policyDefinition"]
    draft_values = sorted(v["value"] for v in _by(draft["types"], "name")["Season"]["values"])
    assert draft_values == ["AUTUMN", "SUMMER", "WINTER"], (
        f"draft exports Season values {draft_values!r} after the edit added AUTUMN"
    )
    draft_rules = {r["id"] for r in draft["rules"]}
    assert draft_rules == {"A1B2C3D4E5F6", "F6E5D4C3B2A1"}, (
        f"draft exports rule ids {sorted(draft_rules)!r} after the edit added a second rule"
    )


def _delete_policy(bedrock, policy_arn: str) -> None:
    """Delete the policy together with its versions; a policy already gone needs nothing."""
    try:
        bedrock.delete_automated_reasoning_policy(policyArn=policy_arn, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
