"""create-policy-engine-cmk-without-caller-kms-permission-denied."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-policy-engine-cmk-without-caller-kms-permission-denied"
GROUP = "encryption"
SERVICES = ["bedrock-agentcore-control", "kms"]

_ENGINE_ACTIONS = [
    "bedrock-agentcore:CreatePolicyEngine",
    "bedrock-agentcore:GetPolicyEngine",
    "bedrock-agentcore:GetPolicyEngineSummary",
]
_KMS_ACTIONS = ["kms:CreateGrant", "kms:Decrypt", "kms:GenerateDataKey", "kms:DescribeKey"]
_KMS_DENIED = "Access denied for the specified KMS key. Verify the key policy grants the required permissions."


def _label(ctx, prefix: str) -> str:
    return "".join(c if c.isalnum() else "_" for c in ctx.unique_name(prefix))[:48]


def _role(ctx, iam, name: str, statements: list) -> str:
    """A role this account may assume, carrying ``statements`` as its only inline policy."""
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda n=name: _gone_ok(lambda: iam.delete_role(RoleName=n), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=name, PolicyName="engine-access",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
    )
    ctx.on_cleanup(lambda n=name: _gone_ok(
        lambda: iam.delete_role_policy(RoleName=n, PolicyName="engine-access"), "NoSuchEntity"))
    return arn


def _gone_ok(undo, *not_found: str) -> None:
    try:
        undo()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in not_found:
            raise


def _session(ctx, role_arn: str):
    """A control-plane client signed as ``role_arn``; a new role is retried until STS accepts it."""
    sts = ctx.client("sts")
    for attempt in range(10):
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName="sim2real-engine")["Credentials"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    return ctx.client("bedrock-agentcore-control", creds={
        "aws_access_key_id": c["AccessKeyId"],
        "aws_secret_access_key": c["SecretAccessKey"],
        "aws_session_token": c["SessionToken"],
    })


def _create_once_permitted(client, **request):
    """CreatePolicyEngine, retried while the role's new permissions propagate."""
    for attempt in range(10):
        try:
            return client.create_policy_engine(**request)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _delete_engine(bac, engine_id: str) -> None:
    """Delete the engine and wait until its summary no longer reads, so the key outlives it."""
    _gone_ok(lambda: bac.delete_policy_engine(policyEngineId=engine_id), "ResourceNotFoundException")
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


def _settled(bac, engine_id: str) -> dict:
    deadline = time.monotonic() + 180
    while True:
        engine = bac.get_policy_engine(policyEngineId=engine_id)
        if engine["status"] != "CREATING" or time.monotonic() > deadline:
            return engine
        time.sleep(2)


def _named(bac, name: str) -> list:
    found, token = [], None
    while True:
        page = bac.list_policy_engine_summaries(**({"nextToken": token} if token else {}))
        found += [e for e in page["policyEngines"] if e.get("name") == name]
        token = page.get("nextToken")
        if not token:
            return found


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreatePolicyEngine uses the caller's own KMS permissions: a caller allowed to create engines
    but holding no KMS permission is denied for a customer managed key, and one with them is not.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/policy-encryption.html
    """
    bac = ctx.client("bedrock-agentcore-control")
    iam = ctx.client("iam")
    kms = ctx.client("kms")

    key_arn = kms.create_key(
        Description="sim2real-policy-engine-caller-permission",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(lambda k=key_arn: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7))

    engine_stmt = {"Effect": "Allow", "Action": _ENGINE_ACTIONS, "Resource": "*"}
    kms_stmt = {"Effect": "Allow", "Action": _KMS_ACTIONS, "Resource": key_arn}
    without_kms = _session(ctx, _role(ctx, iam, ctx.unique_name("sim2real-xsvc-nokms-")[:64], [engine_stmt]))
    with_kms = _session(ctx, _role(ctx, iam, ctx.unique_name("sim2real-xsvc-kms-")[:64], [engine_stmt, kms_stmt]))

    plain = _create_once_permitted(without_kms, name=_label(ctx, "sim2realplain"))
    ctx.on_cleanup(lambda e=plain["policyEngineId"]: _delete_engine(bac, e))
    assert _settled(bac, plain["policyEngineId"])["status"] == "ACTIVE", (
        "the role without KMS permissions could not create an engine without a key"
    )

    name = _label(ctx, "sim2realcmk")
    try:
        result = without_kms.create_policy_engine(name=name, encryptionKeyArn=key_arn)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        ctx.on_cleanup(lambda e=result["policyEngineId"]: _delete_engine(bac, e))
        raise AssertionError("a caller with no KMS permission created an engine with the key")
    assert got == ("AccessDeniedException", _KMS_DENIED), (
        f"the caller without KMS permission got {got!r}, expected ('AccessDeniedException', {_KMS_DENIED!r})"
    )
    assert _named(bac, name) == [], "the denied request left an engine with its name"
    grants = kms.list_grants(KeyId=key_arn)["Grants"]
    assert grants == [], f"the denied request left {len(grants)} grant(s) on the key"

    made = _create_once_permitted(with_kms, name=name, encryptionKeyArn=key_arn)
    ctx.on_cleanup(lambda e=made["policyEngineId"]: _delete_engine(bac, e))
    engine = _settled(bac, made["policyEngineId"])
    assert engine["status"] == "ACTIVE", f"the permitted engine settled in {engine['status']!r}"
    assert engine.get("encryptionKeyArn") == key_arn, (
        f"the permitted engine reports a key ARN of {len(engine.get('encryptionKeyArn') or '')} chars, not the requested key"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
