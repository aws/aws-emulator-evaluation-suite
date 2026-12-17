"""policy-engine-customer-key-grant-retired-on-delete."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "policy-engine-customer-key-grant-retired-on-delete"
GROUP = "encryption"
SERVICES = ["bedrock-agentcore-control", "kms"]

_GRANTEE = "bedrock-agentcore.amazonaws.com"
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


def _engine_gone(control, engine_id: str, budget_s: float = 180.0) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        try:
            state = control.get_policy_engine(policyEngineId=engine_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"policy engine still readable ({state}) after {budget_s} s")
        time.sleep(2)


def _drop_engine(control, engine_id: str) -> None:
    """Delete the engine and wait until it is gone, so its key outlives it."""
    try:
        control.delete_policy_engine(policyEngineId=engine_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _engine_gone(control, engine_id)


def _grants(kms, key_id: str) -> list:
    found, marker = [], None
    while True:
        page = kms.list_grants(KeyId=key_id, **({"Marker": marker} if marker else {}))
        found.extend(page["Grants"])
        if not page.get("Truncated"):
            return found
        marker = page["NextMarker"]


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A policy engine created with a customer managed key reports that key and holds a KMS grant
    on it while it exists; deleting the engine retires that grant.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/policy-encryption.html
    """
    kms = ctx.client("kms")
    control = ctx.client("bedrock-agentcore-control")

    key = kms.create_key(
        Description="sim2real policy engine encryption",
        KeyUsage="ENCRYPT_DECRYPT",
        KeySpec="SYMMETRIC_DEFAULT",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_id, key_arn = key["KeyId"], key["Arn"]
    # Registered first so it runs last, after the engine that uses the key is gone.
    ctx.on_cleanup(
        _teardown(
            lambda: kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7),
            "NotFoundException",
        )
    )
    before = _grants(kms, key_id)
    assert before == [], f"a new key carries {len(before)} grant(s) before any use"

    engine_name = "sim2real_xsvc_" + ctx.unique_name("k").replace("-", "_")
    made = control.create_policy_engine(
        name=engine_name, encryptionKeyArn=key_arn, tags={"sim2real": CHECK}
    )
    engine_id = made["policyEngineId"]
    ctx.on_cleanup(lambda eid=engine_id: _drop_engine(control, eid))

    deadline = time.monotonic() + 180
    while True:
        engine = control.get_policy_engine(policyEngineId=engine_id)
        if engine["status"] == "ACTIVE" or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert engine["status"] == "ACTIVE", (
        f"expected the engine to reach ACTIVE, got {engine['status']!r} "
        f"({engine.get('statusReasons')!r})"
    )
    assert engine["encryptionKeyArn"] == key_arn, "GetPolicyEngine reports another encryptionKeyArn"

    engine_arn = made["policyEngineArn"]
    scoped = {_CONTEXT_KEY: engine_arn}
    held = _grants(kms, key_id)
    service = [g for g in held if g["GranteePrincipal"] == _GRANTEE]
    assert service, (
        f"no grant to {_GRANTEE} on the customer managed key; grantees: "
        f"{sorted(g['GranteePrincipal'] for g in held)!r}"
    )
    unscoped = [g for g in service if g.get("Constraints", {}).get("EncryptionContextSubset") != scoped]
    assert unscoped == [], (
        f"{len(unscoped)} of {len(service)} grant(s) to {_GRANTEE} are not constrained to the "
        "engine's encryption context"
    )
    needed = {"Decrypt", "GenerateDataKey", "DescribeKey"}
    assert any(needed <= set(g["Operations"]) for g in service), (
        f"no {_GRANTEE} grant allows {sorted(needed)!r}: "
        f"{[sorted(g['Operations']) for g in service]!r}"
    )

    control.delete_policy_engine(policyEngineId=engine_id)
    _engine_gone(control, engine_id)
    for op in (control.get_policy_engine, control.delete_policy_engine):
        try:
            op(policyEngineId=engine_id)
        except ClientError as exc:
            err = exc.response["Error"]
            assert err["Code"] == "ResourceNotFoundException", f"{op.__name__}: {err!r}"
            assert err["Message"] == f"Policy engine with ID {engine_id} not found", (
                f"{op.__name__} message: {err['Message']!r}"
            )
        else:
            raise AssertionError(f"{op.__name__} on the deleted engine succeeded")

    deadline = time.monotonic() + 180
    while True:
        left = _grants(kms, key_id)
        if not left or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert left == [], (
        f"{len(left)} grant(s) for the deleted engine remain on the key: "
        f"{sorted(g['GranteePrincipal'] for g in left)!r}"
    )
    still = kms.describe_key(KeyId=key_id)["KeyMetadata"]
    assert still["KeyState"] == "Enabled", f"the key is {still['KeyState']!r} after the engine went"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
