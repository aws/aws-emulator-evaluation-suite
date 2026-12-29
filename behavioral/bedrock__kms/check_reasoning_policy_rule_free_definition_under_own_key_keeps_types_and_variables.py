"""reasoning-policy-rule-free-definition-under-own-key-keeps-types-and-variables."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "reasoning-policy-rule-free-definition-under-own-key-keeps-types-and-variables"
GROUP = "encryption"
SERVICES = ["bedrock", "kms"]

_POLICY_ARN = re.compile(
    r"arn:aws(-[^:]+)?:bedrock:[a-z0-9-]{1,20}:[0-9]{12}:automated-reasoning-policy/[a-z0-9]{12}"
)
_HASH = re.compile(r"[0-9a-z]{128}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _remove_policy(bedrock, arn: str) -> None:
    """Delete the policy and read until it is gone, so the key it uses outlives it."""
    bedrock.delete_automated_reasoning_policy(policyArn=arn)
    deadline = time.monotonic() + 90
    while True:
        try:
            bedrock.get_automated_reasoning_policy(policyArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("policy still reads back 90 s after its delete")
        time.sleep(2)


def _rule_free_definition() -> dict:
    return {
        "version": "1",
        "types": [
            {
                "name": "Membership",
                "description": "The loyalty tier of a shopper.",
                "values": [
                    {"value": "BRONZE", "description": "Entry tier."},
                    {"value": "GOLD", "description": "Top tier."},
                ],
            }
        ],
        "variables": [
            {"name": "tier", "type": "Membership", "description": "The shopper's loyalty tier."},
            {"name": "earnsDoublePoints", "type": "BOOL", "description": "Whether points double."},
        ],
        "rules": [],
    }


def _shape(definition: dict) -> tuple:
    """Types, variables and rules keyed by name or id, each with every description it carries."""
    types = {
        t["name"]: (
            t.get("description"),
            sorted((v["value"], v.get("description")) for v in t.get("values", [])),
        )
        for t in definition.get("types", [])
    }
    variables = {
        v["name"]: (v["type"], v.get("description")) for v in definition.get("variables", [])
    }
    rules = {r["id"]: r["expression"] for r in definition.get("rules", [])}
    return types, variables, rules


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A policy encrypted under a customer key accepts a definition of types and variables with no
    rules, exports it unchanged, and later takes a rule over those variables in an update.

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/create-automated-reasoning-policy.html
    """
    kms = ctx.client("kms")
    bedrock = ctx.client("bedrock")

    key = kms.create_key(
        Description="sim2real rule-free reasoning policy key",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    ctx.on_cleanup(
        lambda k=key["KeyId"]: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7)
    )

    definition = _rule_free_definition()
    name = ctx.unique_name("sim2real-xsvc-arfree-")
    created = bedrock.create_automated_reasoning_policy(
        name=name,
        policyDefinition=definition,
        kmsKeyId=key["Arn"],
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    arn = created["policyArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: _remove_policy(bedrock, a), "ResourceNotFoundException"))
    assert _POLICY_ARN.fullmatch(arn), f"policyArn {arn!r} is not an automated-reasoning-policy ARN"
    assert _HASH.fullmatch(created.get("definitionHash") or ""), (
        f"the create answered definitionHash {created.get('definitionHash')!r}, "
        "expected 128 lowercase alphanumerics"
    )

    got = bedrock.get_automated_reasoning_policy(policyArn=arn)
    assert got.get("kmsKeyArn") == key["Arn"], (
        "the policy does not report the customer key it was created under: "
        f"kmsKeyArn {'absent' if got.get('kmsKeyArn') is None else 'is another key'}"
    )
    assert got["name"] == name, f"policy name read back as {got['name']!r}, expected {name!r}"
    first_hash = got.get("definitionHash")
    assert first_hash == created.get("definitionHash"), (
        "GetAutomatedReasoningPolicy reports a definitionHash other than the create answered"
    )

    exported = bedrock.export_automated_reasoning_policy_version(policyArn=arn)["policyDefinition"]
    want_types, want_vars, _ = _shape(definition)
    got_types, got_vars, got_rules = _shape(exported)
    assert got_types == want_types, f"exported types {got_types!r}, expected {want_types!r}"
    assert got_vars == want_vars, f"exported variables {got_vars!r}, expected {want_vars!r}"
    assert got_rules == {}, f"the rule-free definition exported with rules {got_rules!r}"

    rule = {"id": "L40000000001", "expression": "(=> (= tier GOLD) earnsDoublePoints)"}
    bedrock.update_automated_reasoning_policy(
        policyArn=arn, name=name, policyDefinition={**definition, "rules": [rule]}
    )
    # The updated draft is read until it carries the rule, bounded.
    deadline = time.monotonic() + 60
    while True:
        after = bedrock.export_automated_reasoning_policy_version(policyArn=arn)["policyDefinition"]
        types_after, vars_after, rules_after = _shape(after)
        if rules_after or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert rules_after == {rule["id"]: rule["expression"]}, (
        f"after the update the definition exported rules {rules_after!r}"
    )
    assert (types_after, vars_after) == (want_types, want_vars), (
        f"the update changed types or variables: {types_after!r}, {vars_after!r}"
    )

    reread = bedrock.get_automated_reasoning_policy(policyArn=arn)
    assert reread.get("kmsKeyArn") == key["Arn"], "the update moved the policy off its customer key"
    assert reread.get("definitionHash") != first_hash, (
        "definitionHash is unchanged after a rule was added to the definition"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
