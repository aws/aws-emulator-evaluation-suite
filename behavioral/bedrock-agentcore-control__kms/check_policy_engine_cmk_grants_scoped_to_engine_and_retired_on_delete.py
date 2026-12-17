"""policy-engine-cmk-grants-scoped-to-engine-and-retired-on-delete."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "policy-engine-cmk-grants-scoped-to-engine-and-retired-on-delete"
GROUP = "encryption"
SERVICES = ["bedrock-agentcore-control", "kms"]

_CONTEXT_KEY = "aws:bedrock-agentcore-policy:policy-engine-arn"


def _engine_name(ctx) -> str:
    """A policy engine name: a letter first, then letters, digits and underscores."""
    raw = ctx.unique_name("sim2realgrant")
    return "".join(c if c.isalnum() else "_" for c in raw)[:48]


def _grants_for(kms, key_id: str, engine_arn: str) -> list:
    """Every grant on the key whose encryption-context constraint names this engine."""
    found, marker = [], None
    while True:
        kwargs = {"KeyId": key_id, "Limit": 100}
        if marker:
            kwargs["Marker"] = marker
        page = kms.list_grants(**kwargs)
        for g in page["Grants"]:
            subset = (g.get("Constraints") or {}).get("EncryptionContextSubset") or {}
            if subset.get(_CONTEXT_KEY) == engine_arn:
                found.append(g)
        if not page.get("Truncated"):
            return found
        marker = page["NextMarker"]


def _wait(probe, done, what: str, budget_s: float = 240.0):
    """Poll ``probe`` until ``done(result)``; raise naming ``what`` when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        result = probe()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s}s; last read {result!r}")
        time.sleep(2)


def _engine_gone(bac, engine_id: str) -> bool:
    try:
        bac.get_policy_engine_summary(policyEngineId=engine_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _delete_engine(bac, engine_id: str) -> None:
    """Delete the engine and wait until it no longer reads, so the key outlives it."""
    try:
        bac.delete_policy_engine(policyEngineId=engine_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _wait(lambda: _engine_gone(bac, engine_id), bool, "policy engine deletion")


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A policy engine made with a customer managed key holds two grants on that key, each bound
    by encryption context to the engine's ARN, and deleting the engine retires both grants.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/policy-encryption.html
    """
    bac = ctx.client("bedrock-agentcore-control")
    kms = ctx.client("kms")

    key = kms.create_key(
        Description="sim2real-policy-engine-grants",
        KeySpec="SYMMETRIC_DEFAULT",
        KeyUsage="ENCRYPT_DECRYPT",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_arn = key["Arn"]
    ctx.on_cleanup(
        lambda k=key["KeyId"]: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7)
    )

    created = bac.create_policy_engine(
        name=_engine_name(ctx), encryptionKeyArn=key_arn, tags={"sim2real": CHECK}
    )
    engine_id = created["policyEngineId"]
    engine_arn = created["policyEngineArn"]
    ctx.on_cleanup(lambda e=engine_id: _delete_engine(bac, e))

    engine = _wait(
        lambda: bac.get_policy_engine(policyEngineId=engine_id),
        lambda r: r["status"] != "CREATING",
        "policy engine leaving CREATING",
    )
    assert engine["status"] == "ACTIVE", f"engine settled in {engine['status']!r}, not 'ACTIVE'"
    assert engine.get("encryptionKeyArn") == key_arn, (
        f"GetPolicyEngine reports a key ARN of {len(engine.get('encryptionKeyArn') or '')} chars, not the key it was made with"
    )

    grants = _wait(
        lambda: _grants_for(kms, key_arn, engine_arn),
        lambda g: len(g) >= 2,
        "two engine-scoped grants on the key",
    )
    assert len(grants) == 2, f"expected 2 grants scoped to the engine, found {len(grants)}"
    for g in grants:
        subset = g["Constraints"]["EncryptionContextSubset"]
        assert subset == {_CONTEXT_KEY: engine_arn}, (
            f"grant constraint holds keys {sorted(subset)!r}, expected only the engine ARN under {_CONTEXT_KEY!r}"
        )
    ops = [set(g["Operations"]) for g in grants]
    assert any({"Encrypt", "Decrypt", "GenerateDataKey"} <= o for o in ops), (
        f"no grant allows Encrypt, Decrypt and GenerateDataKey; grant operations were {ops!r}"
    )
    assert all("Decrypt" in o for o in ops), f"every grant should allow Decrypt; got {ops!r}"

    bac.delete_policy_engine(policyEngineId=engine_id)
    _wait(lambda: _engine_gone(bac, engine_id), bool, "policy engine deletion")
    left = _wait(
        lambda: _grants_for(kms, key_arn, engine_arn),
        lambda g: not g,
        "retirement of the engine's grants",
    )
    assert left == [], f"{len(left)} engine-scoped grant(s) still on the key after delete"

    try:
        bac.update_policy_engine(
            policyEngineId=engine_id, description={"optionalValue": "sim2real-after-delete"}
        )
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        raise AssertionError("UpdatePolicyEngine on a deleted engine succeeded")
    assert engine_id in got[1], "the not-found message does not name the deleted engine's id"
    # The engine id is run-specific; the wording around it is fixed.
    normalized = (got[0], got[1].replace(engine_id, "<engine-id>"))
    expected = ("ResourceNotFoundException", "Policy engine with ID <engine-id> not found")
    assert normalized == expected, (
        f"updating the deleted engine gave {normalized!r}, expected {expected!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
