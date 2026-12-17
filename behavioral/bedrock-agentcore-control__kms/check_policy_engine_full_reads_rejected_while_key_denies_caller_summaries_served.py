"""policy-engine-full-reads-rejected-while-key-denies-caller-summaries-served."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "policy-engine-full-reads-rejected-while-key-denies-caller-summaries-served"
GROUP = "encryption"
SERVICES = ["bedrock-agentcore-control", "kms"]

_ENGINE_CTX = "aws:bedrock-agentcore-policy:policy-engine-arn"
_MOVING = ("CREATING", "UPDATING", "DELETING")
_STATEMENT = "permit(principal, action, resource is AgentCore::Gateway);"
_RESOURCE_ID = r"[A-Za-z][A-Za-z0-9_]*-[a-z0-9_]{10}"


def _policy(account: str, engine_arn: str | None = None) -> str:
    """Root owns the key; with ``engine_arn`` the account may not use it for that engine."""
    root = {"AWS": f"arn:aws:iam::{account}:root"}
    doc = [{"Sid": "Owner", "Effect": "Allow", "Principal": root, "Action": "kms:*", "Resource": "*"}]
    if engine_arn:
        doc.append({"Sid": "ShutEngine", "Effect": "Deny", "Principal": root,
                    "Action": ["kms:Encrypt", "kms:Decrypt", "kms:GenerateDataKey"], "Resource": "*",
                    "Condition": {"StringEquals": {f"kms:EncryptionContext:{_ENGINE_CTX}": engine_arn}}})
    return json.dumps({"Version": "2012-10-17", "Statement": doc})


def _retire(kms, key_id: str) -> None:
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _settle(read, what: str) -> dict:
    deadline = time.monotonic() + 180
    while True:
        got = read()
        if got["status"] not in _MOVING:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} was still {got['status']!r} after three minutes")
        time.sleep(2)


def _delete_then_gone(delete, read, what: str) -> None:
    """Issue the delete, then read until not-found, so the key is retired only after."""
    try:
        delete()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 180
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still reads three minutes after its delete")
        time.sleep(2)


def _refusal(call) -> tuple[str, str]:
    """The read's refusal; a key policy change reaches every KMS host eventually, so a served read is retried."""
    for attempt in range(10):
        try:
            answer = call()
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError(f"a read under the shut key kept answering with keys {sorted(answer)!r}")


def _summary_ids(ac, engine_id: str) -> list[str]:
    ids, token = [], None
    while True:
        page = ac.list_policy_summaries(policyEngineId=engine_id, **({"nextToken": token} if token else {}))
        ids.extend(p["policyId"] for p in page["policies"])
        token = page.get("nextToken")
        if not token:
            return ids


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """While its key denies the caller, an engine's GetPolicyEngine and ListPolicies are refused yet
    the summary reads still name the engine, key and policy; once the deny lifts, the definition reads.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/policy-encryption.html
    """
    kms = ctx.client("kms")
    ac = ctx.client("bedrock-agentcore-control")
    tag = ctx.unique_name("")

    key = kms.create_key(
        Description="sim2real-xsvc policy engine key", KeySpec="SYMMETRIC_DEFAULT",
        KeyUsage="ENCRYPT_DECRYPT", Policy=_policy(ctx.account),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    ctx.on_cleanup(lambda kid=key["KeyId"]: _retire(kms, kid))

    engine = ac.create_policy_engine(name=f"sim2real_xsvc_pe_{tag}", encryptionKeyArn=key["Arn"])
    engine_id, engine_arn = engine["policyEngineId"], engine["policyEngineArn"]
    ctx.on_cleanup(lambda eid=engine_id: _delete_then_gone(
        lambda: ac.delete_policy_engine(policyEngineId=eid),
        lambda: ac.get_policy_engine_summary(policyEngineId=eid), "the policy engine"))
    assert re.fullmatch(_RESOURCE_ID, engine_id), (
        f"CreatePolicyEngine returned a policyEngineId of {len(engine_id)} characters off its documented pattern"
    )
    arn = re.fullmatch(
        rf"arn:aws[a-z-]*:bedrock-agentcore:{re.escape(ctx.region)}:{ctx.account}:policy-engine/({_RESOURCE_ID})",
        engine_arn,
    )
    assert arn and arn.group(1) == engine_id, (
        f"CreatePolicyEngine returned an ARN of {len(engine_arn)} characters, well formed: {bool(arn)}, "
        f"ending in the policyEngineId: {bool(arn) and arn.group(1) == engine_id}"
    )
    active = _settle(lambda: ac.get_policy_engine(policyEngineId=engine_id), "the policy engine")
    assert (active["status"], active.get("encryptionKeyArn")) == ("ACTIVE", key["Arn"]), (
        f"the engine settled {active['status']!r}, key is ours: {active.get('encryptionKeyArn') == key['Arn']}"
    )

    made = ac.create_policy(policyEngineId=engine_id, name=f"sim2real_xsvc_pol_{tag}",
                            definition={"cedar": {"statement": _STATEMENT}},
                            validationMode="IGNORE_ALL_FINDINGS")
    policy_id = made["policyId"]
    ctx.on_cleanup(lambda pid=policy_id: _delete_then_gone(
        lambda: ac.delete_policy(policyEngineId=engine_id, policyId=pid),
        lambda: ac.get_policy_summary(policyEngineId=engine_id, policyId=pid), "the policy"))
    assert re.fullmatch(_RESOURCE_ID, policy_id) and policy_id != engine_id, (
        f"CreatePolicy returned a policyId of {len(policy_id)} characters, on its documented pattern: "
        f"{bool(re.fullmatch(_RESOURCE_ID, policy_id))}, same as the engine's: {policy_id == engine_id}"
    )
    ready = _settle(lambda: ac.get_policy(policyEngineId=engine_id, policyId=policy_id), "the policy")
    assert ready["status"] == "ACTIVE", f"the policy settled {ready['status']!r}: {ready.get('statusReasons')!r}"

    kms.put_key_policy(KeyId=key["KeyId"], PolicyName="default", Policy=_policy(ctx.account, engine_arn))
    shut = {"on": True}
    # the deny is lifted in cleanup only when the run stopped before lifting it itself
    ctx.on_cleanup(lambda: shut["on"] and kms.put_key_policy(KeyId=key["KeyId"], PolicyName="default",
                                                             Policy=_policy(ctx.account)))
    # a direct Encrypt under the engine's context shows when the deny has reached KMS
    for attempt in range(10):
        try:
            kms.encrypt(KeyId=key["KeyId"], Plaintext=b"x", EncryptionContext={_ENGINE_CTX: engine_arn})
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException":
                raise
            break
        if attempt == 9:
            raise AssertionError("the engine-scoped deny never refused a direct Encrypt")
        time.sleep(min(2 ** attempt, 8))

    denied = ("AccessDeniedException",
              "Access denied for the specified KMS key. Verify the key policy grants the required permissions.")
    engine_read = _refusal(lambda: ac.get_policy_engine(policyEngineId=engine_id))
    assert engine_read == denied, f"GetPolicyEngine under the shut key answered {engine_read!r}"
    listing = _refusal(lambda: ac.list_policies(policyEngineId=engine_id))
    list_denied = (
        "AccessDeniedException",
        "Policies in the list cannot be decrypted, because the encryption key cannot be accessed: "
        f"{denied[1]}\nUse `ListPolicySummaries` instead to omit fields which potentially contain "
        "sensitive information.",
    )
    assert listing == list_denied, f"ListPolicies under the shut key answered {listing!r}"

    summary = ac.get_policy_engine_summary(policyEngineId=engine_id)
    assert (summary["policyEngineId"], summary["status"], summary.get("encryptionKeyArn")) == (
        engine_id, "ACTIVE", key["Arn"]
    ), (
        f"the engine summary under the shut key reads status {summary['status']!r}, "
        f"key is ours: {summary.get('encryptionKeyArn') == key['Arn']}"
    )
    assert _summary_ids(ac, engine_id) == [policy_id], "ListPolicySummaries does not name exactly our policy"

    kms.put_key_policy(KeyId=key["KeyId"], PolicyName="default", Policy=_policy(ctx.account))
    shut["on"] = False
    listed = None
    for attempt in range(10):
        try:
            listed = ac.list_policies(policyEngineId=engine_id)["policies"]
            break
        except ClientError as exc:
            # the lifted deny reaches KMS eventually; only the graded refusal is waited out
            if (exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")) != list_denied or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 8))
    assert [(p["policyId"], p["definition"]["cedar"]["statement"]) for p in listed] == [(policy_id, _STATEMENT)], (
        f"after the deny lifts ListPolicies returns {len(listed)} policies; statements "
        f"{[p.get('definition') for p in listed]!r}"
    )
    reopened = ac.get_policy_engine(policyEngineId=engine_id)
    assert (reopened["status"], reopened.get("encryptionKeyArn")) == ("ACTIVE", key["Arn"]), (
        f"after the deny lifts GetPolicyEngine reads status {reopened['status']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
