"""update-evaluator-rotation-moves-rubric-to-second-key."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-evaluator-rotation-moves-rubric-to-second-key"
GROUP = "encryption"
SERVICES = ["bedrock-agentcore-control", "kms"]

_CONTEXT = "kms:EncryptionContext:aws:bedrock-agentcore:evaluatorArn"
_PROMPT = "Decide whether the assistant cited a source for each claim.\n\nContext: {context}"
_JUDGE_MODEL = "amazon.nova-lite-v1:0"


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


def _schedule_key_deletion_checked(kms, **kwargs) -> None:
    """ScheduleKeyDeletion that tolerates only a key already pending deletion.

    Its invalid-state refusal counts as done only for a key DescribeKey reads as pending
    deletion; any other state, or a failed read, raises the refusal.
    """
    try:
        kms.schedule_key_deletion(**kwargs)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "KMSInvalidStateException":
            raise
        try:
            state = kms.describe_key(KeyId=kwargs["KeyId"])["KeyMetadata"]["KeyState"]
        except Exception:
            raise exc from None
        if state not in ("PendingDeletion", "PendingReplicaDeletion"):
            raise


def _policy(account: str, *denied_evaluators: str) -> str:
    """Root holds the key; Decrypt is refused for any listed evaluator's encryption context."""
    statements = [{"Sid": "RootHoldsKey", "Effect": "Allow",
                   "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
                   "Action": "kms:*", "Resource": "*"}]
    if denied_evaluators:
        statements.append({"Sid": "NoDecryptFor", "Effect": "Deny",
                           "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
                           "Action": "kms:Decrypt", "Resource": "*",
                           "Condition": {"StringEquals": {_CONTEXT: list(denied_evaluators)}}})
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


def _new_key(ctx, kms, label: str) -> tuple[str, str]:
    meta = kms.create_key(Description=f"sim2real evaluator key {label}",
                          Policy=_policy(ctx.account),
                          Tags=[{"TagKey": "sim2real", "TagValue": CHECK}])["KeyMetadata"]
    key_id = meta["KeyId"]
    ctx.on_cleanup(_teardown(
        lambda: _schedule_key_deletion_checked(kms, KeyId=key_id, PendingWindowInDays=7),
        "NotFoundException",
    ))
    return meta["Arn"], key_id


def _config() -> dict:
    return {"llmAsAJudge": {
        "instructions": _PROMPT,
        "ratingScale": {"categorical": [
            {"label": "Cited", "definition": "Every claim names where it came from"},
            {"label": "Uncited", "definition": "At least one claim has no source"},
        ]},
        "modelConfig": {"bedrockEvaluatorModelConfig": {"modelId": _JUDGE_MODEL}},
    }}


def _gone(acc, evaluator_id: str, *, budget_s: float = 120.0) -> None:
    """DeleteEvaluator and read until not found, so its keys outlive it."""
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
            raise AssertionError(f"evaluator still readable {budget_s}s after its delete")
        time.sleep(2)


def _evaluator(ctx, acc, name: str, key_arn: str) -> tuple[str, str]:
    made = acc.create_evaluator(evaluatorName=name, level="TRACE", evaluatorConfig=_config(),
                                kmsKeyArn=key_arn, tags={"sim2real": CHECK})
    evaluator_id = made["evaluatorId"]
    ctx.on_cleanup(_teardown(lambda: _gone(acc, evaluator_id), "ResourceNotFoundException"))
    return evaluator_id, made["evaluatorArn"]


def _settled(acc, evaluator_id: str, *, budget_s: float = 180.0) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        meta = acc.get_evaluator(evaluatorId=evaluator_id, includedData="METADATA_ONLY")
        if meta["status"] not in ("CREATING", "UPDATING"):
            return meta
        if time.monotonic() > deadline:
            raise AssertionError(f"evaluator held {meta['status']!r} for {budget_s}s")
        time.sleep(2)


def _full(acc, evaluator_id: str):
    """('ok', response) for a full read, else (code, message)."""
    try:
        return "ok", acc.get_evaluator(evaluatorId=evaluator_id, includedData="ALL_DATA")
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")


def _until(acc, evaluator_id: str, readable: bool, *, budget_s: float = 120.0):
    """Full reads until one is readable (or refused, when ``readable`` is False)."""
    deadline = time.monotonic() + budget_s
    while True:
        got = _full(acc, evaluator_id)
        if (got[0] == "ok") == readable:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"full read never became readable={readable} in {budget_s}s: "
                                 f"last {got[0]!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c7", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateEvaluator naming a second customer key re-encrypts the rubric under it: a Decrypt deny
    on the first key stops reaching the evaluator, and one on the second key now refuses its read.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/evaluations-encryption.html
    """
    kms = ctx.client("kms")
    acc = ctx.client("bedrock-agentcore-control")
    first_arn, first_id = _new_key(ctx, kms, "first")
    second_arn, second_id = _new_key(ctx, kms, "second")

    stem = ctx.unique_name("sim2real_rot").replace("-", "_")[:44]
    moved_id, moved_arn = _evaluator(ctx, acc, f"{stem}_mv", first_arn)
    # A twin left on the first key proves when a deny there is in force.
    stay_id, stay_arn = _evaluator(ctx, acc, f"{stem}_st", first_arn)
    for evaluator_id in (moved_id, stay_id):
        meta = _settled(acc, evaluator_id)
        assert meta["status"] == "ACTIVE", f"evaluator settled {meta['status']!r}"
        assert meta.get("kmsKeyArn") == first_arn, "evaluator does not report the first key"

    acc.update_evaluator(evaluatorId=moved_id, kmsKeyArn=second_arn)
    meta = _settled(acc, moved_id)
    assert meta["status"] == "ACTIVE", f"rotation settled {meta['status']!r}"
    reported = {first_arn: "the first key", second_arn: "the second key"}.get(
        meta.get("kmsKeyArn"), "another key or none")
    assert reported == "the second key", f"after rotation the evaluator reports {reported}"

    kms.put_key_policy(KeyId=first_id, PolicyName="default",
                       Policy=_policy(ctx.account, moved_arn, stay_arn))
    stay_code, stay_msg = _until(acc, stay_id, readable=False)
    lead = stay_msg.split(" User: ", 1)[0]
    assert (stay_code, lead) == (
        "AccessDeniedException",
        f"The caller does not have permission to use the KMS key: {first_arn}.",
    ), f"twin on the first key under the deny gave {(stay_code, lead)!r}"
    got = _full(acc, moved_id)
    assert got[0] == "ok", f"rotated evaluator's full read under the first key's deny gave {got!r}"
    judge = got[1]["evaluatorConfig"]["llmAsAJudge"]
    assert judge["instructions"] == _PROMPT, f"rotated instructions read {judge['instructions']!r}"
    labels = [c["label"] for c in judge["ratingScale"]["categorical"]]
    assert labels == ["Cited", "Uncited"], f"rotated rating scale labels read {labels!r}"

    kms.put_key_policy(KeyId=second_id, PolicyName="default",
                       Policy=_policy(ctx.account, moved_arn))
    code, message = _until(acc, moved_id, readable=False)
    lead = message.split(" User: ", 1)[0]
    assert (code, lead) == (
        "AccessDeniedException",
        f"The caller does not have permission to use the KMS key: {second_arn}.",
    ), f"rotated evaluator under the second key's deny gave {(code, lead)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
