"""update-evaluator-adds-customer-key-encryption."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-evaluator-adds-customer-key-encryption"
GROUP = "encryption"
SERVICES = ["bedrock-agentcore-control", "kms"]

_RUBRIC = "Score how polite the reply is toward the user.\n\nContext: {context}"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _key_policy(account: str, blocked: list[str]) -> str:
    """Account root administers the key; each evaluator ARN in ``blocked`` loses Decrypt."""
    root = {"AWS": f"arn:aws:iam::{account}:root"}
    stmts = [{"Sid": "Admin", "Effect": "Allow", "Principal": root, "Action": "kms:*",
              "Resource": "*"}]
    if blocked:
        stmts.append({
            "Sid": "BlockEvaluators", "Effect": "Deny", "Principal": root,
            "Action": "kms:Decrypt", "Resource": "*",
            "Condition": {"StringEquals": {
                "kms:EncryptionContext:aws:bedrock-agentcore:evaluatorArn": blocked}},
        })
    return json.dumps({"Version": "2012-10-17", "Statement": stmts})


def _settle(acc, evaluator_id: str, *, budget_s: float = 180.0) -> dict:
    """Metadata reads until the evaluator is out of a transitional status."""
    deadline = time.monotonic() + budget_s
    while True:
        meta = acc.get_evaluator(evaluatorId=evaluator_id, includedData="METADATA_ONLY")
        if meta["status"] not in ("CREATING", "UPDATING"):
            return meta
        if time.monotonic() > deadline:
            raise AssertionError(f"evaluator stuck in {meta['status']!r} for {budget_s}s")
        time.sleep(2)


def _remove(acc, evaluator_id: str, *, budget_s: float = 120.0) -> None:
    """DeleteEvaluator, then read until not-found."""
    acc.delete_evaluator(evaluatorId=evaluator_id)
    deadline = time.monotonic() + budget_s
    while True:
        try:
            acc.get_evaluator(evaluatorId=evaluator_id, includedData="METADATA_ONLY")
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"deleted evaluator still readable after {budget_s}s")
        time.sleep(2)


def _read_all(acc, evaluator_id: str):
    try:
        return "ok", acc.get_evaluator(evaluatorId=evaluator_id, includedData="ALL_DATA")
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")


def _until_refused(acc, evaluator_id: str, *, budget_s: float = 120.0):
    """ALL_DATA reads until one is refused; a new key policy takes effect eventually."""
    deadline = time.monotonic() + budget_s
    while True:
        outcome = _read_all(acc, evaluator_id)
        if outcome[0] != "ok":
            return outcome
        if time.monotonic() > deadline:
            raise AssertionError(f"ALL_DATA read still succeeds {budget_s}s after the deny")
        time.sleep(2)


def _until_readable(acc, evaluator_id: str, *, budget_s: float = 120.0) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        outcome = _read_all(acc, evaluator_id)
        if outcome[0] == "ok":
            return outcome[1]
        if time.monotonic() > deadline:
            raise AssertionError(f"ALL_DATA read still refused after {budget_s}s: {outcome!r}")
        time.sleep(2)


def _schedule_key_deletion_checked(kms, **kwargs) -> None:
    """ScheduleKeyDeletion; its invalid-state refusal counts as done only for a key DescribeKey
    reads as pending deletion, and any other state, or a failed read, raises the refusal."""
    try:
        kms.schedule_key_deletion(**kwargs)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "KMSInvalidStateException":
            raise
        try:
            state = kms.describe_key(KeyId=kwargs["KeyId"])["KeyMetadata"]["KeyState"]
        except Exception:
            raise exc
        if state not in ("PendingDeletion", "PendingReplicaDeletion"):
            raise


@tags("axis:happy-path", "cap:c7", "concern:representation", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """UpdateEvaluator with a kmsKeyArn on an unencrypted evaluator puts its rubric under that key:
    a Decrypt deny for the evaluator's context is inert before the update and blocks reads after.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/evaluations-encryption.html
    """
    kms = ctx.client("kms")
    acc = ctx.client("bedrock-agentcore-control")
    evaluator_name = ctx.unique_name("upk_").replace("-", "_")[:48]

    meta_key = kms.create_key(
        Description="key added to an evaluator by update",
        Policy=_key_policy(ctx.account, []),
        Tags=[{"TagKey": "check", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_arn, key_id = meta_key["Arn"], meta_key["KeyId"]
    ctx.on_cleanup(_teardown(
        lambda: _schedule_key_deletion_checked(kms, KeyId=key_id, PendingWindowInDays=7),
        "NotFoundException",
    ))

    def judge_config() -> dict:
        return {"llmAsAJudge": {
            "instructions": _RUBRIC,
            "ratingScale": {"numerical": [
                {"value": 0.0, "label": "Rude", "definition": "Dismissive or hostile wording"},
                {"value": 1.0, "label": "Polite", "definition": "Courteous wording throughout"},
            ]},
            "modelConfig": {"bedrockEvaluatorModelConfig": {
                "modelId": "global.amazon.nova-2-lite-v1:0"}},
        }}

    made = acc.create_evaluator(evaluatorName=evaluator_name, level="TRACE",
                                evaluatorConfig=judge_config(), tags={"check": CHECK})
    evaluator_id, evaluator_arn = made["evaluatorId"], made["evaluatorArn"]
    ctx.on_cleanup(_teardown(lambda: _remove(acc, evaluator_id), "ResourceNotFoundException"))

    # A twin encrypted under the key from creation shows when the deny is in force.
    twin = acc.create_evaluator(evaluatorName=f"{evaluator_name[:44]}_enc", level="TRACE",
                                evaluatorConfig=judge_config(), kmsKeyArn=key_arn,
                                tags={"check": CHECK})
    twin_id, twin_arn = twin["evaluatorId"], twin["evaluatorArn"]
    ctx.on_cleanup(_teardown(lambda: _remove(acc, twin_id), "ResourceNotFoundException"))
    twin_meta = _settle(acc, twin_id)
    assert twin_meta["status"] == "ACTIVE", f"encrypted twin settled in {twin_meta['status']!r}"
    _until_readable(acc, twin_id)

    before = _settle(acc, evaluator_id)
    assert before["status"] == "ACTIVE", f"new evaluator settled in {before['status']!r}"
    assert "kmsKeyArn" not in before, (
        f"an evaluator created without a key reports kmsKeyArn {before.get('kmsKeyArn')!r}"
    )

    # Control: once the deny refuses the encrypted twin, it still leaves the unencrypted
    # evaluator's full read untouched.
    kms.put_key_policy(KeyId=key_id, PolicyName="default",
                       Policy=_key_policy(ctx.account, [evaluator_arn, twin_arn]))
    twin_code, twin_message = _until_refused(acc, twin_id)
    assert (twin_code, twin_message.split(" User: ", 1)[0]) == (
        "AccessDeniedException",
        f"The caller does not have permission to use the KMS key: {key_arn}.",
    ), f"full read of the encrypted twin under the deny gave {twin_code!r}"
    plain = _read_all(acc, evaluator_id)
    assert plain[0] == "ok", f"unencrypted evaluator's full read under the deny gave {plain[0]!r}"
    assert plain[1]["evaluatorConfig"]["llmAsAJudge"]["instructions"] == _RUBRIC, (
        "unencrypted evaluator's full read returned instructions "
        f"{plain[1]['evaluatorConfig']['llmAsAJudge']['instructions']!r}"
    )
    kms.put_key_policy(KeyId=key_id, PolicyName="default",
                       Policy=_key_policy(ctx.account, []))

    acc.update_evaluator(evaluatorId=evaluator_id, kmsKeyArn=key_arn)
    after = _settle(acc, evaluator_id)
    assert after["status"] == "ACTIVE", f"update settled in {after['status']!r}"
    assert after.get("kmsKeyArn") == key_arn, (
        f"after the update the evaluator reports kmsKeyArn {after.get('kmsKeyArn')!r}"
    )
    full = _until_readable(acc, evaluator_id)
    judge = full["evaluatorConfig"]["llmAsAJudge"]
    assert judge["instructions"] == _RUBRIC, (
        f"instructions changed when encryption was added: {judge['instructions']!r}"
    )
    values = [p["value"] for p in judge["ratingScale"]["numerical"]]
    assert values == [0.0, 1.0], f"rating scale values after the update were {values!r}"

    kms.put_key_policy(KeyId=key_id, PolicyName="default",
                       Policy=_key_policy(ctx.account, [evaluator_arn]))
    code, message = _until_refused(acc, evaluator_id)
    # The rest of the message names the calling principal and KMS request ids.
    lead = message.split(" User: ", 1)[0]
    assert (code, lead) == (
        "AccessDeniedException",
        f"The caller does not have permission to use the KMS key: {key_arn}.",
    ), f"full read of the now-encrypted evaluator under the deny gave {(code, lead)!r}"

    still = acc.get_evaluator(evaluatorId=evaluator_id, includedData="METADATA_ONLY")
    assert still.get("kmsKeyArn") == key_arn and still["status"] == "ACTIVE", (
        f"metadata read under the deny gave kmsKeyArn {still.get('kmsKeyArn')!r} "
        f"status {still['status']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
