"""create-policy-engine-with-disabled-key-rejected-until-enabled."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-policy-engine-with-disabled-key-rejected-until-enabled"
GROUP = "encryption"
SERVICES = ["bedrock-agentcore-control", "kms"]

_UNUSABLE = "KMS key is in Disabled state, must be Enabled"


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; a success raises naming the result."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _summaries_named(bac, name: str) -> list:
    found, token = [], None
    while True:
        kwargs = {"nextToken": token} if token else {}
        page = bac.list_policy_engine_summaries(**kwargs)
        found += [s for s in page["policyEngines"] if s.get("name") == name]
        token = page.get("nextToken")
        if not token:
            return found


def _key_state(kms, key_id: str, want: str) -> str:
    """Poll DescribeKey until the key reports ``want``."""
    deadline = time.monotonic() + 60
    while True:
        state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
        if state == want or time.monotonic() > deadline:
            return state
        time.sleep(1)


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
            raise AssertionError(f"policy engine still readable {240}s after delete")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreatePolicyEngine refuses a disabled customer managed key and creates nothing; once the
    same key is enabled, the identical request creates an ACTIVE engine that reports that key.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/policy-encryption.html
    """
    bac = ctx.client("bedrock-agentcore-control")
    kms = ctx.client("kms")
    name = "".join(c if c.isalnum() else "_" for c in ctx.unique_name("sim2realdis"))[:48]

    key = kms.create_key(
        Description="sim2real-policy-engine-disabled-key",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_arn = key["Arn"]
    ctx.on_cleanup(
        lambda k=key["KeyId"]: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7)
    )

    kms.disable_key(KeyId=key_arn)
    state = _key_state(kms, key_arn, "Disabled")
    assert state == "Disabled", f"key reports {state!r} after DisableKey, expected 'Disabled'"

    got = _refusal(lambda: bac.create_policy_engine(name=name, encryptionKeyArn=key_arn))
    assert got == ("ValidationException", _UNUSABLE), (
        f"a disabled key gave {got!r}, expected ('ValidationException', {_UNUSABLE!r})"
    )
    stray = _summaries_named(bac, name)
    for s in stray:
        ctx.on_cleanup(lambda e=s["policyEngineId"]: _delete_engine(bac, e))
    assert stray == [], f"the refused create left {len(stray)} engine(s) named like the request"

    kms.enable_key(KeyId=key_arn)
    state = _key_state(kms, key_arn, "Enabled")
    assert state == "Enabled", f"key reports {state!r} after EnableKey, expected 'Enabled'"

    created = bac.create_policy_engine(name=name, encryptionKeyArn=key_arn)
    engine_id = created["policyEngineId"]
    ctx.on_cleanup(lambda e=engine_id: _delete_engine(bac, e))
    deadline = time.monotonic() + 180
    while True:
        engine = bac.get_policy_engine(policyEngineId=engine_id)
        if engine["status"] != "CREATING" or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert engine["status"] == "ACTIVE", f"engine settled in {engine['status']!r}, not 'ACTIVE'"
    assert engine.get("encryptionKeyArn") == key_arn, (
        f"the engine reports a key ARN of {len(engine.get('encryptionKeyArn') or '')} chars, not the enabled key"
    )
    listed = _summaries_named(bac, name)
    assert [s["policyEngineId"] for s in listed] == [engine_id], (
        f"ListPolicyEngineSummaries holds {len(listed)} engine(s) with the name, expected the one created"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
