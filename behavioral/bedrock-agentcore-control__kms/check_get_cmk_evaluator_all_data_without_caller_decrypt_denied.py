"""get-cmk-evaluator-all-data-without-caller-decrypt-denied."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-cmk-evaluator-all-data-without-caller-decrypt-denied"
GROUP = "encryption"
SERVICES = ["bedrock-agentcore-control", "kms"]

_INSTRUCTIONS = "Judge whether the reply answers the question that was asked.\n\nContext: {context}"
_SCALE = {
    "numerical": [
        {"label": "misses", "value": 0.0, "definition": "Does not answer the question"},
        {"label": "answers", "value": 1.0, "definition": "Answers the question"},
    ]
}
_SESSION = "sim2real-evreader"


def _gone_ok(undo, *not_found: str) -> None:
    try:
        undo()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in not_found:
            raise


def _reader(ctx, iam) -> tuple:
    """(client, role name) for a new role that may read evaluators and holds no KMS permission."""
    name = ctx.unique_name("sim2real-xsvc-evreader-")[:64]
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
    ctx.on_cleanup(lambda: _gone_ok(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=name, PolicyName="read-evaluators",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "bedrock-agentcore:GetEvaluator", "Resource": "*",
        }]}),
    )
    ctx.on_cleanup(lambda: _gone_ok(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="read-evaluators"), "NoSuchEntity"))
    sts = ctx.client("sts")
    for attempt in range(10):
        try:
            c = sts.assume_role(RoleArn=arn, RoleSessionName=_SESSION)["Credentials"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    return ctx.client("bedrock-agentcore-control", creds={
        "aws_access_key_id": c["AccessKeyId"],
        "aws_secret_access_key": c["SecretAccessKey"],
        "aws_session_token": c["SessionToken"],
    }), name


def _delete_evaluator(bac, evaluator_id: str) -> None:
    """Delete the evaluator and wait until it no longer reads, so the key outlives it."""
    _gone_ok(lambda: bac.delete_evaluator(evaluatorId=evaluator_id), "ResourceNotFoundException")
    deadline = time.monotonic() + 180
    while True:
        try:
            bac.get_evaluator(evaluatorId=evaluator_id, includedData="METADATA_ONLY")
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("evaluator still readable 180s after delete")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Reading a customer-key evaluator's instructions needs the caller's own kms:Decrypt: a caller
    without it is denied ALL_DATA yet reads METADATA_ONLY, and the key holder reads the plaintext.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/evaluations-encryption.html
    """
    bac = ctx.client("bedrock-agentcore-control")
    iam = ctx.client("iam")
    kms = ctx.client("kms")

    key_arn = kms.create_key(
        Description="sim2real-evaluator-caller-decrypt",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(lambda: kms.schedule_key_deletion(KeyId=key_arn, PendingWindowInDays=7))

    created = bac.create_evaluator(
        evaluatorName="".join(c if c.isalnum() else "_" for c in ctx.unique_name("sim2realev"))[:48],
        evaluatorConfig={"llmAsAJudge": {
            "instructions": _INSTRUCTIONS,
            "ratingScale": _SCALE,
            "modelConfig": {"bedrockEvaluatorModelConfig": {
                "modelId": "amazon.nova-lite-v1:0"}},
        }},
        level="TRACE",
        kmsKeyArn=key_arn,
        tags={"sim2real": CHECK},
    )
    evaluator_id = created["evaluatorId"]
    ctx.on_cleanup(lambda: _delete_evaluator(bac, evaluator_id))

    deadline = time.monotonic() + 180
    while True:
        full = bac.get_evaluator(evaluatorId=evaluator_id, includedData="ALL_DATA")
        if full["status"] != "CREATING" or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert full["status"] == "ACTIVE", f"evaluator settled in {full['status']!r}, not 'ACTIVE'"
    assert full.get("kmsKeyArn") == key_arn, f"evaluator reports a key ARN of {len(full.get('kmsKeyArn') or '')} chars, not its key"
    judge = full["evaluatorConfig"]["llmAsAJudge"]
    assert judge["instructions"] == _INSTRUCTIONS, (
        f"the key holder read instructions {judge['instructions']!r}, not what was written"
    )

    reader, role = _reader(ctx, iam)
    for attempt in range(10):
        try:
            meta = reader.get_evaluator(evaluatorId=evaluator_id, includedData="METADATA_ONLY")
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    assert meta["evaluatorId"] == evaluator_id and meta.get("kmsKeyArn") == key_arn, (
        f"METADATA_ONLY id matches: {meta['evaluatorId'] == evaluator_id}, key matches: {meta.get('kmsKeyArn') == key_arn}"
    )
    shown = (meta.get("evaluatorConfig") or {}).get("llmAsAJudge") or {}
    assert "instructions" not in shown, "METADATA_ONLY returned the encrypted instructions"

    try:
        leaked = reader.get_evaluator(evaluatorId=evaluator_id, includedData="ALL_DATA")
    except ClientError as exc:
        code, msg = exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    else:
        raise AssertionError(f"ALL_DATA without kms:Decrypt succeeded: status {leaked['status']!r}")
    session = f"arn:aws:sts::{ctx.account}:assumed-role/{role}/{_SESSION}"
    # KMS appends a transport trailer holding its per-call request id; the denial ends before it.
    text = msg.split(" (Service: Kms,", 1)[0]
    assert key_arn in text, "the kms:Decrypt denial does not name the evaluator's key"
    assert session in text, "the kms:Decrypt denial does not name the denied role session"
    # The key ARN and the session ARN are run-specific; the wording around them is fixed.
    normalized = (code, text.replace(key_arn, "<key-arn>").replace(session, "<session-arn>"))
    expected = (
        "AccessDeniedException",
        "The caller does not have permission to use the KMS key: <key-arn>. User: <session-arn> "
        "is not authorized to perform: kms:Decrypt on resource: <key-arn> because no "
        "identity-based policy allows the kms:Decrypt action",
    )
    assert normalized == expected, (
        f"ALL_DATA without kms:Decrypt gave {normalized!r}, expected {expected!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
