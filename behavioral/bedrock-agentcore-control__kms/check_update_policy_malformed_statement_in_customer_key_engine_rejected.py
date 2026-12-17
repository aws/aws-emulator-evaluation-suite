"""update-policy-malformed-statement-in-customer-key-engine-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-policy-malformed-statement-in-customer-key-engine-rejected"
GROUP = "encryption"
SERVICES = ["bedrock-agentcore-control", "kms"]

_ORIGINAL = "permit(principal, action, resource is AgentCore::Gateway);"
_UNCLOSED = "permit(principal, action, resource is AgentCore::Gateway"
_NEIGHBOUR = "forbid(principal, action, resource is AgentCore::Gateway);"
_MALFORMED_MESSAGE = "When parsing the policy statement, the following errors occurred:\n* unexpected end of input"
_IN_FLIGHT = ("CREATING", "UPDATING", "DELETING")
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _account_key_policy(account: str) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": [{
        "Sid": "AccountIamGoverns", "Effect": "Allow",
        "Principal": {"AWS": f"arn:aws:iam::{account}:root"}, "Action": "kms:*", "Resource": "*"}]})


def _skip_missing(undo, *codes: str):
    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return go


def _pending_delete(kms, key_id: str) -> None:
    """Schedule the key's deletion; an already-pending key passes only after a read shows it."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "NotFoundException":
            return
        if code == "KMSInvalidStateException":
            if kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"] == "PendingDeletion":
                return
        raise


def _ident(ctx, prefix: str) -> str:
    return "".join(ch if ch.isalnum() else "_" for ch in ctx.unique_name(prefix))[:40]


def _steady(read, label: str, budget_s: float = 180.0) -> dict:
    stop = time.monotonic() + budget_s
    while True:
        item = read()
        if item["status"] not in _IN_FLIGHT:
            return item
        if time.monotonic() > stop:
            raise AssertionError(f"{label} still {item['status']!r} after {budget_s:.0f} s")
        time.sleep(2)


def _until_missing(read, label: str, budget_s: float = 180.0) -> None:
    stop = time.monotonic() + budget_s
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError(f"{label} still readable {budget_s:.0f} s after its delete")
        time.sleep(2)


def _grant_ids(kms, key_arn: str) -> set:
    ids, kwargs = set(), {"KeyId": key_arn}
    while True:
        page = kms.list_grants(**kwargs)
        ids |= {g["GrantId"] for g in page["Grants"]}
        if not page.get("Truncated"):
            return ids
        kwargs["Marker"] = page["NextMarker"]


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdatePolicy in an engine under a customer key refuses an unparseable Cedar statement with a
    ValidationException; the stored statement still decrypts unchanged, and its legal neighbour applies.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/manage-policies-engines.html
    """
    kms = ctx.client("kms")
    ac = ctx.client("bedrock-agentcore-control")

    key_arn = kms.create_key(Description="sim2real policy update key", KeySpec="SYMMETRIC_DEFAULT",
                             KeyUsage="ENCRYPT_DECRYPT", Policy=_account_key_policy(ctx.account),
                             Tags=[{"TagKey": "sim2real", "TagValue": CHECK}])["KeyMetadata"]["Arn"]
    ctx.on_cleanup(lambda k=key_arn: _pending_delete(kms, k))
    assert re.fullmatch(rf"arn:[^:]+:kms:{re.escape(ctx.region)}:{ctx.account}:key/{_UUID}", key_arn), (
        f"CreateKey returned an ARN of {len(key_arn)} chars that is not a key ARN in this account and Region"
    )

    engine_name = _ident(ctx, "s2rupdeng")
    engine_id = ac.create_policy_engine(name=engine_name, encryptionKeyArn=key_arn)["policyEngineId"]

    def _drop_engine(eid=engine_id) -> None:
        _skip_missing(lambda: ac.delete_policy_engine(policyEngineId=eid), "ResourceNotFoundException")()
        _until_missing(lambda: ac.get_policy_engine_summary(policyEngineId=eid), "the policy engine")

    ctx.on_cleanup(_drop_engine)
    assert re.fullmatch(rf"{re.escape(engine_name)}-[a-z0-9_]{{10}}", engine_id), (
        "CreatePolicyEngine returned an id that is not the engine name plus a 10-character suffix"
    )
    engine = _steady(lambda: ac.get_policy_engine(policyEngineId=engine_id), "the policy engine")
    assert (engine["status"], engine.get("encryptionKeyArn")) == ("ACTIVE", key_arn), (
        f"the engine settled {engine['status']!r} reporting a key ARN of "
        f"{len(engine.get('encryptionKeyArn') or '')} chars, expected ACTIVE under the created key"
    )

    policy_name = _ident(ctx, "s2rupdpol")
    policy_id = ac.create_policy(
        policyEngineId=engine_id, name=policy_name, description="allows gateway calls",
        definition={"cedar": {"statement": _ORIGINAL}}, validationMode="IGNORE_ALL_FINDINGS",
    )["policyId"]

    def _drop_policy(pid=policy_id) -> None:
        _skip_missing(lambda: ac.delete_policy(policyEngineId=engine_id, policyId=pid), "ResourceNotFoundException")()
        _until_missing(lambda: ac.get_policy_summary(policyEngineId=engine_id, policyId=pid), "the policy")

    ctx.on_cleanup(_drop_policy)
    assert re.fullmatch(rf"{re.escape(policy_name)}-[a-z0-9_]{{10}}", policy_id), (
        "CreatePolicy returned an id that is not the policy name plus a 10-character suffix"
    )
    read = lambda: ac.get_policy(policyEngineId=engine_id, policyId=policy_id)  # noqa: E731
    first = _steady(read, "the policy")
    assert (first["status"], first["definition"]["cedar"]["statement"]) == ("ACTIVE", _ORIGINAL), (
        f"the new policy settled {first['status']!r} holding {first['definition']!r}"
    )
    grants_before = _grant_ids(kms, key_arn)
    assert grants_before, "the ACTIVE engine holds no KMS grant on its customer key"

    refused = None
    try:
        made = ac.update_policy(policyEngineId=engine_id, policyId=policy_id,
                                definition={"cedar": {"statement": _UNCLOSED}}, validationMode="IGNORE_ALL_FINDINGS")
    except ClientError as exc:
        refused = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        raise AssertionError(f"UpdatePolicy accepted an unclosed Cedar statement, answering {made.get('status')!r}")
    assert refused == ("ValidationException", _MALFORMED_MESSAGE), (
        f"UpdatePolicy with an unclosed statement answered {refused!r}, "
        f"expected ('ValidationException', {_MALFORMED_MESSAGE!r})"
    )

    kept = read()
    assert (kept["status"], kept["definition"]["cedar"]["statement"]) == ("ACTIVE", _ORIGINAL), (
        f"after the refused update the policy reads {kept['status']!r} holding {kept['definition']!r}"
    )
    grants_after = _grant_ids(kms, key_arn)
    assert grants_after == grants_before, (
        f"the refused update changed the key's grants from {len(grants_before)} to {len(grants_after)}"
    )

    ac.update_policy(policyEngineId=engine_id, policyId=policy_id,
                     definition={"cedar": {"statement": _NEIGHBOUR}}, validationMode="IGNORE_ALL_FINDINGS")
    applied = _steady(read, "the updated policy")
    assert (applied["status"], applied["definition"]["cedar"]["statement"]) == ("ACTIVE", _NEIGHBOUR), (
        f"the well-formed update settled {applied['status']!r} holding {applied['definition']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
