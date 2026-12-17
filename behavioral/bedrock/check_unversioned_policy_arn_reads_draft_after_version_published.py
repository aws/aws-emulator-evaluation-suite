"""unversioned-policy-arn-reads-draft-after-version-published."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "unversioned-policy-arn-reads-draft-after-version-published"
GROUP = "versioning"
SERVICES = ["bedrock"]

_DEFINITION = {
    "version": "1",
    "types": [
        {
            "name": "Climate",
            "description": "The climate class of a greenhouse bay.",
            "values": [
                {"value": "HUMID", "description": "Kept above seventy percent humidity."},
                {"value": "ARID", "description": "Kept below twenty percent humidity."},
            ],
        }
    ],
    "variables": [
        {"name": "bayClimate", "type": "Climate", "description": "The climate class of the bay."},
        {"name": "needsMisting", "type": "BOOL", "description": "Whether the bay is misted daily."},
    ],
    "rules": [
        {"id": "RULEBAYMIST1", "expression": "(=> (= bayClimate HUMID) needsMisting)"},
    ],
}

# The draft after publishing: the same definition with one more rule.
_REVISED = {
    **_DEFINITION,
    "rules": _DEFINITION["rules"] + [{"id": "RULEBAYDRY01", "expression": "(=> (= bayClimate ARID) (not needsMisting))"}],
}

_HASH = re.compile(r"^[0-9a-z]{128}$")


def _rule_ids(bedrock, arn):
    """The rule ids of the definition exported under arn, sorted."""
    exported = bedrock.export_automated_reasoning_policy_version(policyArn=arn)["policyDefinition"]
    return sorted(rule["id"] for rule in exported["rules"])


def _remove_policy(bedrock, arn):
    """Force-delete the policy with its versions; a policy already gone needs nothing."""
    try:
        bedrock.delete_automated_reasoning_policy(policyArn=arn, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Reading a policy by its unversioned ARN returns the DRAFT under that same ARN even once a
    numbered version exists: a draft edited after publishing reads back edited there, while the
    version-suffixed ARN still reads the published snapshot.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_GetAutomatedReasoningPolicy.html
    """
    bedrock = ctx.client("bedrock")
    created = bedrock.create_automated_reasoning_policy(
        name=ctx.unique_name("sim2real-ardraft-"),
        policyDefinition=_DEFINITION,
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    base_arn = created["policyArn"]
    ctx.on_cleanup(lambda arn=base_arn: _remove_policy(bedrock, arn))
    arn_shape = rf"^arn:aws(-[^:]+)?:bedrock:{re.escape(ctx.region)}:[0-9]{{12}}:automated-reasoning-policy/[a-z0-9]{{12}}$"
    assert re.fullmatch(arn_shape, base_arn), "created policy ARN is not an unversioned policy ARN of this Region"
    first_hash = created["definitionHash"]
    assert _HASH.fullmatch(first_hash), "created definitionHash is not 128 lowercase alphanumerics"

    published = bedrock.create_automated_reasoning_policy_version(
        policyArn=base_arn, lastUpdatedDefinitionHash=first_hash
    )
    version_arn = f"{base_arn}:1"
    assert (published["policyArn"], published["version"]) == (version_arn, "1"), (
        f"first published version is {(published['policyArn'], published['version'])!r}, "
        f"expected the base ARN with suffix ':1' and version '1'"
    )

    revised = bedrock.update_automated_reasoning_policy(policyArn=base_arn, policyDefinition=_REVISED)
    assert revised["policyArn"] == base_arn, "updating the draft answered an ARN other than the unversioned one"
    second_hash = revised["definitionHash"]
    assert _HASH.fullmatch(second_hash), "updated definitionHash is not 128 lowercase alphanumerics"
    assert second_hash != first_hash, "adding a rule to the draft left its definitionHash unchanged"

    draft = bedrock.get_automated_reasoning_policy(policyArn=base_arn)
    assert draft["version"] == "DRAFT", f"unversioned read reports version {draft['version']!r}, expected 'DRAFT'"
    assert draft["policyArn"] == base_arn, "unversioned read answers an ARN other than the unversioned one"
    assert draft["policyId"] == base_arn.rsplit("/", 1)[1], "unversioned read policyId is not the ARN's resource id"
    assert draft["definitionHash"] == second_hash, "unversioned read does not carry the edited draft's definitionHash"

    snapshot = bedrock.get_automated_reasoning_policy(policyArn=version_arn)
    assert snapshot["version"] == "1", f"versioned read reports version {snapshot['version']!r}, expected '1'"
    assert snapshot["policyArn"] == version_arn, "versioned read answers an ARN other than the ':1' one"
    assert snapshot["policyId"] == draft["policyId"], "version policyId differs from the draft's"
    assert snapshot["definitionHash"] == first_hash, "versioned read does not carry the published definitionHash"

    want_draft = sorted(rule["id"] for rule in _REVISED["rules"])
    want_snapshot = sorted(rule["id"] for rule in _DEFINITION["rules"])
    got_draft, got_snapshot = _rule_ids(bedrock, base_arn), _rule_ids(bedrock, version_arn)
    assert got_draft == want_draft, f"unversioned export holds rules {got_draft!r}, expected {want_draft!r}"
    assert got_snapshot == want_snapshot, f"':1' export holds rules {got_snapshot!r}, expected {want_snapshot!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
