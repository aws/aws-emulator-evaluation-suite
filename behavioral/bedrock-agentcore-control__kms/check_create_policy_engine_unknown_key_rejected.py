"""create-policy-engine-unknown-key-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-policy-engine-unknown-key-rejected"
GROUP = "encryption"
SERVICES = ["bedrock-agentcore-control", "kms"]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_engine(control, engine_id: str, budget_s: float = 180.0) -> None:
    """Delete the engine and wait until it is gone, so its key outlives it."""
    try:
        control.delete_policy_engine(policyEngineId=engine_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            control.get_policy_engine(policyEngineId=engine_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"policy engine still readable {budget_s} s after its delete")
        time.sleep(2)


def _engine_names(control) -> set:
    names, token = set(), None
    while True:
        page = control.list_policy_engines(**({"nextToken": token} if token else {}))
        names.update(item["name"] for item in page["policyEngines"])
        token = page.get("nextToken")
        if not token:
            return names


def _name(ctx, seed: str) -> str:
    return "sim2real_xsvc_" + ctx.unique_name(seed).replace("-", "_")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreatePolicyEngine refuses an encryptionKeyArn naming no KMS key and creates no engine, while
    the same request naming a key the caller created succeeds and reports that key.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/policy-encryption.html
    """
    kms = ctx.client("kms")
    control = ctx.client("bedrock-agentcore-control")

    key = kms.create_key(
        Description="sim2real policy engine key",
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

    control_name = _name(ctx, "c")
    made = control.create_policy_engine(
        name=control_name, encryptionKeyArn=key_arn, tags={"sim2real": CHECK}
    )
    ctx.on_cleanup(lambda eid=made["policyEngineId"]: _drop_engine(control, eid))
    deadline = time.monotonic() + 180
    while True:
        engine = control.get_policy_engine(policyEngineId=made["policyEngineId"])
        if engine["status"] == "ACTIVE" or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert engine["status"] == "ACTIVE", f"control engine ended {engine['status']!r}, not ACTIVE"
    assert engine["encryptionKeyArn"] == key_arn, "the control engine reports another key"

    missing_arn = key_arn.replace(key_id, str(uuid.uuid4()))
    refused_name = _name(ctx, "u")
    try:
        accepted = control.create_policy_engine(
            name=refused_name, encryptionKeyArn=missing_arn, tags={"sim2real": CHECK}
        )
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        ctx.on_cleanup(lambda eid=accepted["policyEngineId"]: _drop_engine(control, eid))
        raise AssertionError("CreatePolicyEngine accepted an encryptionKeyArn that names no key")
    expected = (
        "ValidationException",
        "The specified KMS key was not found. Verify the encryptionKeyArn is correct.",
    )
    assert got == expected, f"expected {expected!r}, got {got!r}"

    names = _engine_names(control)
    assert refused_name not in names, f"engine {refused_name!r} is listed although its create was refused"
    assert control_name in names, f"control engine {control_name!r} is missing from ListPolicyEngines"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
