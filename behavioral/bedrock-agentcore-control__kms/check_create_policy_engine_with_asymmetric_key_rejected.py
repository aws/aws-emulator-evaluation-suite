"""create-policy-engine-with-asymmetric-key-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-policy-engine-with-asymmetric-key-rejected"
GROUP = "encryption"
SERVICES = ["bedrock-agentcore-control", "kms"]

_NOT_SYMMETRIC = "KMS key must be symmetric (SYMMETRIC_DEFAULT)"


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; a success raises naming the result."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _clean(ctx, prefix: str) -> str:
    return "".join(c if c.isalnum() else "_" for c in ctx.unique_name(prefix))[:48]


def _new_key(ctx, kms, spec: str) -> str:
    meta = kms.create_key(
        Description=f"sim2real-policy-engine-{spec.lower()}",
        KeySpec=spec,
        KeyUsage="ENCRYPT_DECRYPT",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    ctx.on_cleanup(lambda k=meta["KeyId"]: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7))
    return meta["Arn"]


def _grant_count(kms, key_arn: str) -> int:
    total, marker = 0, None
    while True:
        page = kms.list_grants(KeyId=key_arn, **({"Marker": marker} if marker else {}))
        total += len(page["Grants"])
        if not page.get("Truncated"):
            return total
        marker = page["NextMarker"]


def _delete_engine(bac, engine_id: str) -> None:
    """Delete the engine and wait until it no longer reads, so the key outlives it."""
    try:
        bac.delete_policy_engine(policyEngineId=engine_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 240
    while True:
        try:
            bac.get_policy_engine_summary(policyEngineId=engine_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("policy engine still readable 240s after delete")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreatePolicyEngine takes only a symmetric encryption key: an enabled RSA encryption key is
    refused with no grant made on it, while a symmetric key in the same request is accepted.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/policy-encryption.html
    """
    bac = ctx.client("bedrock-agentcore-control")
    kms = ctx.client("kms")

    rsa_arn = _new_key(ctx, kms, "RSA_2048")
    got = _refusal(lambda: bac.create_policy_engine(name=_clean(ctx, "sim2realrsa"), encryptionKeyArn=rsa_arn))
    assert got == ("ValidationException", _NOT_SYMMETRIC), (
        f"an RSA_2048 key gave {got!r}, expected ('ValidationException', {_NOT_SYMMETRIC!r})"
    )
    grants = _grant_count(kms, rsa_arn)
    assert grants == 0, f"the refused create left {grants} grant(s) on the asymmetric key"

    sym_arn = _new_key(ctx, kms, "SYMMETRIC_DEFAULT")
    created = bac.create_policy_engine(name=_clean(ctx, "sim2realsym"), encryptionKeyArn=sym_arn)
    engine_id = created["policyEngineId"]
    ctx.on_cleanup(lambda e=engine_id: _delete_engine(bac, e))
    deadline = time.monotonic() + 180
    while True:
        engine = bac.get_policy_engine(policyEngineId=engine_id)
        if engine["status"] != "CREATING" or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert engine["status"] == "ACTIVE", f"engine settled in {engine['status']!r}, not 'ACTIVE'"
    assert engine.get("encryptionKeyArn") == sym_arn, (
        f"the engine reports a key ARN of {len(engine.get('encryptionKeyArn') or '')} chars, not the symmetric key"
    )
    deadline = time.monotonic() + 120
    while True:
        held = _grant_count(kms, sym_arn)
        if held >= 2 or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert held == 2, f"the accepted engine holds {held} grant(s) on its key, expected 2"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
