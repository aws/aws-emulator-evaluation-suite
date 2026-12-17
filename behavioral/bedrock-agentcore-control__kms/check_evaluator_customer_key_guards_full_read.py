"""evaluator-customer-key-guards-full-read."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "evaluator-customer-key-guards-full-read"
GROUP = "encryption"
SERVICES = ["bedrock-agentcore-control", "kms"]

_CONTEXT_KEY = "kms:EncryptionContext:aws:bedrock-agentcore:evaluatorArn"
_INSTRUCTIONS = "Judge whether the reply answers the question asked.\n\nContext: {context}"
_SCALE = {
    "categorical": [
        {"label": "Answered", "definition": "The reply addresses the question directly"},
        {"label": "Missed", "definition": "The reply leaves the question unanswered"},
    ]
}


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


def _admin_policy(account: str, deny_arn: str | None = None) -> str:
    """The account-administered key policy, optionally denying Decrypt for one evaluator."""
    statements = [
        {
            "Sid": "AccountAdministers",
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
            "Action": "kms:*",
            "Resource": "*",
        }
    ]
    if deny_arn:
        statements.append(
            {
                "Sid": "NoDecryptForOneEvaluator",
                "Effect": "Deny",
                "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
                "Action": "kms:Decrypt",
                "Resource": "*",
                "Condition": {"StringEquals": {_CONTEXT_KEY: deny_arn}},
            }
        )
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


def _wait_status(acc, evaluator_id: str, *, budget_s: float = 180.0) -> dict:
    """GetEvaluator until the evaluator leaves CREATING/UPDATING; raises at the deadline."""
    deadline = time.monotonic() + budget_s
    while True:
        got = acc.get_evaluator(evaluatorId=evaluator_id, includedData="METADATA_ONLY")
        if got["status"] not in ("CREATING", "UPDATING"):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"evaluator still {got['status']!r} after {budget_s}s")
        time.sleep(2)


def _delete_evaluator(acc, evaluator_id: str, *, budget_s: float = 120.0) -> None:
    """Delete the evaluator and wait until a read reports it gone."""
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
            raise AssertionError(f"evaluator {evaluator_id!r} still readable after {budget_s}s")
        time.sleep(2)


def _full_read_outcome(acc, evaluator_id: str):
    """``("ok", response)`` for a successful ALL_DATA read, else ``(code, message)``."""
    try:
        return "ok", acc.get_evaluator(evaluatorId=evaluator_id, includedData="ALL_DATA")
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")


def _poll_full_read(acc, evaluator_id: str, want_ok: bool, *, budget_s: float = 120.0):
    """Repeat the ALL_DATA read until it succeeds (``want_ok``) or is refused; key policy
    changes take effect eventually."""
    deadline = time.monotonic() + budget_s
    while True:
        outcome = _full_read_outcome(acc, evaluator_id)
        if (outcome[0] == "ok") == want_ok:
            return outcome
        if time.monotonic() > deadline:
            raise AssertionError(
                f"full read never became {'readable' if want_ok else 'refused'} in "
                f"{budget_s}s; last outcome {outcome[0]!r}"
            )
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
    """An evaluator created with a customer managed key keeps its instructions under that key:
    denying Decrypt for its encryption context blocks the full read but not the metadata read.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/evaluations-encryption.html
    """
    kms = ctx.client("kms")
    acc = ctx.client("bedrock-agentcore-control")
    name = ctx.unique_name("evk_").replace("-", "_")[:48]

    key = kms.create_key(
        Description="evaluator encryption key",
        KeySpec="SYMMETRIC_DEFAULT",
        KeyUsage="ENCRYPT_DECRYPT",
        Policy=_admin_policy(ctx.account),
        Tags=[{"TagKey": "check", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_arn, key_id = key["Arn"], key["KeyId"]
    ctx.on_cleanup(_teardown(
        lambda: _schedule_key_deletion_checked(kms, KeyId=key_id, PendingWindowInDays=7),
        "NotFoundException",
    ))

    created = acc.create_evaluator(
        evaluatorName=name,
        level="TRACE",
        kmsKeyArn=key_arn,
        evaluatorConfig={
            "llmAsAJudge": {
                "instructions": _INSTRUCTIONS,
                "ratingScale": _SCALE,
                "modelConfig": {
                    "bedrockEvaluatorModelConfig": {
                        "modelId": "global.amazon.nova-2-lite-v1:0"
                    }
                },
            }
        },
        tags={"check": CHECK},
    )
    evaluator_id, evaluator_arn = created["evaluatorId"], created["evaluatorArn"]
    ctx.on_cleanup(_teardown(lambda: _delete_evaluator(acc, evaluator_id),
                             "ResourceNotFoundException"))

    settled = _wait_status(acc, evaluator_id)
    assert settled["status"] == "ACTIVE", f"evaluator settled in {settled['status']!r}"
    assert settled.get("kmsKeyArn") == key_arn, (
        f"metadata read reports kmsKeyArn {settled.get('kmsKeyArn')!r}, not the key it was "
        "created with"
    )

    state, full = _poll_full_read(acc, evaluator_id, want_ok=True)
    judge = full["evaluatorConfig"]["llmAsAJudge"]
    assert judge["instructions"] == _INSTRUCTIONS, (
        f"decrypted instructions differ from what was written: {judge['instructions']!r}"
    )
    labels = [c["label"] for c in judge["ratingScale"]["categorical"]]
    assert labels == ["Answered", "Missed"], f"decrypted rating scale labels were {labels!r}"

    kms.put_key_policy(KeyId=key_id, PolicyName="default",
                       Policy=_admin_policy(ctx.account, deny_arn=evaluator_arn))
    code, message = _poll_full_read(acc, evaluator_id, want_ok=False)
    # The message goes on to name the calling principal and KMS request ids; the key sentence
    # is the part that is the service's contract.
    key_sentence = message.split(" User: ", 1)[0]
    assert (code, key_sentence) == (
        "AccessDeniedException",
        f"The caller does not have permission to use the KMS key: {key_arn}.",
    ), f"full read under a Decrypt deny returned {(code, key_sentence)!r}"

    meta = acc.get_evaluator(evaluatorId=evaluator_id, includedData="METADATA_ONLY")
    assert meta["evaluatorName"] == name and meta["status"] == "ACTIVE", (
        f"metadata read under the deny returned name {meta['evaluatorName']!r} "
        f"status {meta['status']!r}"
    )
    assert meta.get("kmsKeyArn") == key_arn, (
        f"metadata read under the deny reports kmsKeyArn {meta.get('kmsKeyArn')!r}"
    )

    kms.put_key_policy(KeyId=key_id, PolicyName="default", Policy=_admin_policy(ctx.account))
    _, restored = _poll_full_read(acc, evaluator_id, want_ok=True)
    again = restored["evaluatorConfig"]["llmAsAJudge"]["instructions"]
    assert again == _INSTRUCTIONS, f"instructions after lifting the deny were {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
