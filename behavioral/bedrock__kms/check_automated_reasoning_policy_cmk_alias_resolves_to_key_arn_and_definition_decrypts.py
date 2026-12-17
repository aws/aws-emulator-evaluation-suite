"""automated-reasoning-policy-cmk-alias-resolves-to-key-arn-and-definition-decrypts."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "automated-reasoning-policy-cmk-alias-resolves-to-key-arn-and-definition-decrypts"
GROUP = "encryption"
SERVICES = ["bedrock", "kms"]

_TAG = [{"key": "sim2real", "value": CHECK}]


def _definition() -> dict:
    return {
        "version": "1",
        "types": [],
        "variables": [
            {
                "name": "orderTotal",
                "type": "INT",
                "description": "The order total in whole dollars.",
            },
            {
                "name": "freeShipping",
                "type": "BOOL",
                "description": "Whether the order ships at no charge.",
            },
        ],
        "rules": [
            {
                "id": "K10000000001",
                "expression": "(=> (>= orderTotal 50) freeShipping)",
                "alternateExpression": "Orders of 50 dollars or more ship free.",
            },
        ],
    }


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _schedule_key_deletion(kms, key_id: str) -> None:
    kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)


def _delete_policy_and_wait(bedrock, policy_arn: str) -> None:
    """Delete the policy, then poll until a read reports it gone, so the key outlives it."""
    try:
        bedrock.delete_automated_reasoning_policy(policyArn=policy_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 60
    while True:
        try:
            bedrock.get_automated_reasoning_policy(policyArn=policy_arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("policy still readable 60 s after its delete")
        time.sleep(2)


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """A policy created with a customer key named by alias reports that key's ARN, and its
    definition, stored under the key, decrypts back unchanged on export.
    """
    kms = ctx.client("kms")
    bedrock = ctx.client("bedrock")

    key = kms.create_key(
        Description="sim2real automated reasoning policy key",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_id = key["KeyId"]
    ctx.on_cleanup(lambda k=key_id: _schedule_key_deletion(kms, k))

    alias = "alias/" + ctx.unique_name("sim2real-xsvc-arkey-")
    kms.create_alias(AliasName=alias, TargetKeyId=key_id)
    ctx.on_cleanup(
        _teardown(lambda a=alias: kms.delete_alias(AliasName=a), "NotFoundException")
    )

    name = ctx.unique_name("sim2real-xsvc-arpol-")
    definition = _definition()
    created = bedrock.create_automated_reasoning_policy(
        name=name, policyDefinition=definition, kmsKeyId=alias, tags=_TAG
    )
    policy_arn = created["policyArn"]
    ctx.on_cleanup(lambda p=policy_arn: _delete_policy_and_wait(bedrock, p))

    described = kms.describe_key(KeyId=alias)["KeyMetadata"]
    assert described["KeyId"] == key_id, (
        f"the alias resolved to a key other than the one created: {described['KeyId']!r}"
    )

    got = bedrock.get_automated_reasoning_policy(policyArn=policy_arn)
    assert got.get("kmsKeyArn") == key["Arn"], (
        f"policy reports kmsKeyArn {got.get('kmsKeyArn')!r}, expected the ARN of the key "
        f"the alias names"
    )
    assert got["name"] == name, f"policy name read back as {got['name']!r}, expected {name!r}"

    exported = bedrock.export_automated_reasoning_policy_version(policyArn=policy_arn)[
        "policyDefinition"
    ]
    assert exported.get("version") == definition["version"], (
        f"exported version {exported.get('version')!r}, expected {definition['version']!r}"
    )
    assert exported.get("types", []) == definition["types"], (
        f"exported types {exported.get('types')!r}, expected {definition['types']!r}"
    )
    got_rules = {
        r["id"]: (r["expression"], r.get("alternateExpression")) for r in exported["rules"]
    }
    want_rules = {
        r["id"]: (r["expression"], r["alternateExpression"]) for r in definition["rules"]
    }
    assert got_rules == want_rules, f"exported rules {got_rules!r}, expected {want_rules!r}"
    got_vars = {
        v["name"]: (v["type"], v.get("description")) for v in exported["variables"]
    }
    want_vars = {
        v["name"]: (v["type"], v["description"]) for v in definition["variables"]
    }
    assert got_vars == want_vars, f"exported variables {got_vars!r}, expected {want_vars!r}"

    listed = set()
    for page in bedrock.get_paginator("list_automated_reasoning_policies").paginate():
        listed.update(p["policyArn"] for p in page["automatedReasoningPolicySummaries"])
    assert policy_arn in listed, "the encrypted policy is missing from ListAutomatedReasoningPolicies"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
