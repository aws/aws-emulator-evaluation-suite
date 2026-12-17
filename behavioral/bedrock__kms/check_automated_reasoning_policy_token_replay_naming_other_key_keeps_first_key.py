"""automated-reasoning-policy-token-replay-naming-other-key-keeps-first-key."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "automated-reasoning-policy-token-replay-naming-other-key-keeps-first-key"
GROUP = "idempotency"
SERVICES = ["bedrock", "kms"]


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


def _own_key(ctx, kms, label: str) -> dict:
    """A symmetric key of the check's own, scheduled for deletion as the last cleanup step."""
    meta = kms.create_key(
        Description=f"sim2real reasoning policy {label} key",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    ctx.on_cleanup(lambda k=meta["KeyId"]: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7))
    return meta


def _drop_policy(bedrock, arn: str) -> None:
    """Delete the policy and poll until it reads not-found, so its key outlives it."""
    bedrock.delete_automated_reasoning_policy(policyArn=arn)
    deadline = time.monotonic() + 40
    while True:
        try:
            bedrock.get_automated_reasoning_policy(policyArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("the deleted policy still reads back after 40 s")
        time.sleep(2)


def _arns_named(bedrock, name: str) -> list[str]:
    arns = []
    for page in bedrock.get_paginator("list_automated_reasoning_policies").paginate():
        arns.extend(
            p["policyArn"] for p in page["automatedReasoningPolicySummaries"] if p["name"] == name
        )
    return arns


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CreateAutomatedReasoningPolicy replay reusing the token but naming another customer key
    is ignored: it answers the original policy, which still reports the first key and the
    definition it was created with.
    """
    kms = ctx.client("kms")
    bedrock = ctx.client("bedrock")
    first_key = _own_key(ctx, kms, "first")
    other_key = _own_key(ctx, kms, "other")

    name = ctx.unique_name("sim2real-xsvc-artok-")
    definition = {
        "version": "1",
        "types": [],
        "variables": [
            {"name": "basketValue", "type": "INT", "description": "Basket value in dollars."},
            {"name": "shipsFree", "type": "BOOL", "description": "Whether shipping is free."},
        ],
        "rules": [{"id": "S20000000001", "expression": "(=> (>= basketValue 50) shipsFree)"}],
    }
    request = {
        "name": name,
        "policyDefinition": definition,
        "clientRequestToken": uuid.uuid4().hex,
        "kmsKeyId": first_key["Arn"],
        "tags": [{"key": "sim2real", "value": CHECK}],
    }
    arn = bedrock.create_automated_reasoning_policy(**request)["policyArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: _drop_policy(bedrock, a), "ResourceNotFoundException"))
    shape = rf"arn:[^:]+:bedrock:{re.escape(ctx.region)}:{ctx.account}:automated-reasoning-policy/[a-z0-9]+"
    assert re.fullmatch(shape, arn), f"policyArn has an unexpected shape: {arn!r}"

    again = bedrock.create_automated_reasoning_policy(**request)["policyArn"]
    assert again == arn, "the identical replay answered a different policyArn than the first create"

    swapped = bedrock.create_automated_reasoning_policy(**{**request, "kmsKeyId": other_key["Arn"]})
    if swapped["policyArn"] != arn:
        ctx.on_cleanup(
            _teardown(lambda a=swapped["policyArn"]: _drop_policy(bedrock, a), "ResourceNotFoundException")
        )
    assert swapped["policyArn"] == arn, (
        "the replay naming another key answered a different policyArn than the first create"
    )

    got = bedrock.get_automated_reasoning_policy(policyArn=arn)
    assert got.get("kmsKeyArn") == first_key["Arn"], (
        "after the replay the policy reports kmsKeyArn "
        f"{'the other key' if got.get('kmsKeyArn') == other_key['Arn'] else repr(got.get('kmsKeyArn'))}, "
        "expected the first key's ARN"
    )

    exported = bedrock.export_automated_reasoning_policy_version(policyArn=arn)["policyDefinition"]
    rules = {r["id"]: r["expression"] for r in exported.get("rules", [])}
    assert rules == {"S20000000001": definition["rules"][0]["expression"]}, (
        f"after the replay the definition exported as rules {rules!r}"
    )
    names = sorted(v["name"] for v in exported.get("variables", []))
    assert names == ["basketValue", "shipsFree"], f"exported variables were {names!r}"

    named = _arns_named(bedrock, name)
    assert named == [arn], f"ListAutomatedReasoningPolicies shows {len(named)} policies named as created, expected 1"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
