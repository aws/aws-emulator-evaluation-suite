"""policy-engine-cmk-grants-bound-to-engine-and-retired-on-delete."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "policy-engine-cmk-grants-bound-to-engine-and-retired-on-delete"
GROUP = "encryption"
SERVICES = ["bedrock-agentcore-control", "kms"]

_CONTEXT_KEY = "aws:bedrock-agentcore-policy:policy-engine-arn"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _engine_status(bac, engine_id: str, done: tuple[str, ...]) -> dict:
    deadline = time.monotonic() + 240
    while True:
        got = bac.get_policy_engine(policyEngineId=engine_id)
        if got["status"] in done:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"policy engine still {got['status']!r} after 240 s")
        time.sleep(2)


def _await_active(bac, engine_id: str) -> dict:
    """Poll until the engine is ACTIVE; a failed create is asserted with its reasons."""
    deadline = time.monotonic() + 240
    while True:
        got = bac.get_policy_engine(policyEngineId=engine_id)
        if got["status"] == "ACTIVE":
            return got
        assert got["status"] != "CREATE_FAILED", (
            f"policy engine create failed: {got.get('statusReasons')!r}"
        )
        if time.monotonic() > deadline:
            raise AssertionError(f"policy engine still {got['status']!r} after 240 s, expected ACTIVE")
        time.sleep(2)


def _await_gone(bac, engine_id: str) -> None:
    deadline = time.monotonic() + 240
    while True:
        try:
            got = bac.get_policy_engine(policyEngineId=engine_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"policy engine still {got['status']!r} 240 s after delete")
        time.sleep(2)


def _retire_engine(bac, engine_id: str) -> None:
    """Delete the engine once it leaves CREATING, then wait until a read no longer finds it."""
    try:
        _engine_status(bac, engine_id, ("ACTIVE", "CREATE_FAILED", "UPDATE_FAILED", "DELETING"))
        bac.delete_policy_engine(policyEngineId=engine_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _await_gone(bac, engine_id)


def _bound_grants(kms, key_arn: str, engine_arn: str) -> list[dict]:
    """Grants on the key whose encryption-context constraint names this engine."""
    found: list[dict] = []
    for page in kms.get_paginator("list_grants").paginate(KeyId=key_arn):
        for grant in page["Grants"]:
            constraint = grant.get("Constraints", {}).get("EncryptionContextSubset", {})
            if constraint.get(_CONTEXT_KEY) == engine_arn:
                found.append(grant)
    return found


def _grants_covering(kms, key_arn: str, engine_arn: str, needed: set[str]) -> list[dict]:
    """Poll until the grants bound to the engine together allow every operation in needed."""
    deadline = time.monotonic() + 120
    while True:
        grants = _bound_grants(kms, key_arn, engine_arn)
        allowed = {op for g in grants for op in g["Operations"]}
        if grants and needed <= allowed:
            return grants
        if time.monotonic() > deadline:
            raise AssertionError(
                f"{len(grants)} grant(s) bound to the engine after 120 s allow {sorted(allowed)!r}, "
                f"expected at least {sorted(needed)!r}"
            )
        time.sleep(2)


def _grants_retired(kms, key_arn: str, engine_arn: str) -> list[dict]:
    """Poll until no grant on the key is bound to the engine; return what is left at the deadline."""
    deadline = time.monotonic() + 120
    while True:
        grants = _bound_grants(kms, key_arn, engine_arn)
        if not grants or time.monotonic() > deadline:
            return grants
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A policy engine created with a customer managed key holds KMS grants on that key, bound to
    the engine's ARN by encryption context, that allow Encrypt, Decrypt and GenerateDataKey; deleting
    the engine retires them.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/policy-encryption.html
    """
    bac = ctx.client("bedrock-agentcore-control")
    kms = ctx.client("kms")

    key = kms.create_key(
        KeySpec="SYMMETRIC_DEFAULT",
        KeyUsage="ENCRYPT_DECRYPT",
        Description=CHECK,
        Tags=[{"TagKey": "purpose", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_arn = key["Arn"]
    ctx.on_cleanup(
        _teardown(
            lambda k=key["KeyId"]: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7),
            "NotFoundException",
        )
    )

    raw = ctx.unique_name("cmkpe").replace("-", "_")
    name = "".join(ch for ch in raw if ch.isalnum() or ch == "_")[:48]
    made = bac.create_policy_engine(name=name, encryptionKeyArn=key_arn, tags={"purpose": CHECK})
    engine_id = made["policyEngineId"]
    ctx.on_cleanup(lambda e=engine_id: _retire_engine(bac, e))

    engine = _await_active(bac, engine_id)
    assert engine.get("encryptionKeyArn") == key_arn, (
        f"GetPolicyEngine encryptionKeyArn is {engine.get('encryptionKeyArn')!r}, not the key"
    )
    engine_arn = engine["policyEngineArn"]

    _grants_covering(kms, key_arn, engine_arn, {"Encrypt", "Decrypt", "GenerateDataKey"})

    bac.delete_policy_engine(policyEngineId=engine_id)
    _await_gone(bac, engine_id)
    left = _grants_retired(kms, key_arn, engine_arn)
    assert left == [], f"grants bound to the deleted engine remain: {left!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
