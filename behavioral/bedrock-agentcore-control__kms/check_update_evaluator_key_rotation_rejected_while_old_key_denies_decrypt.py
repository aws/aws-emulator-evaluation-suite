"""update-evaluator-key-rotation-rejected-while-old-key-denies-decrypt."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-evaluator-key-rotation-rejected-while-old-key-denies-decrypt"
GROUP = "encryption"
SERVICES = ["bedrock-agentcore-control", "kms"]

_EC_KEY = "kms:EncryptionContext:aws:bedrock-agentcore:evaluatorArn"
_RUBRIC = "Grade whether the answer stays within the scope of the question.\n\nContext: {context}"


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


def _doc(account: str, blocked: str | None = None) -> str:
    """Key policy: the account administers the key, and ``blocked`` (an evaluator) gets no Decrypt."""
    root = {"AWS": f"arn:aws:iam::{account}:root"}
    body = [{"Sid": "Owner", "Effect": "Allow", "Principal": root, "Action": "kms:*",
             "Resource": "*"}]
    if blocked:
        body.append({"Sid": "WithholdDecrypt", "Effect": "Deny", "Principal": root,
                     "Action": "kms:Decrypt", "Resource": "*",
                     "Condition": {"StringEquals": {_EC_KEY: blocked}}})
    return json.dumps({"Version": "2012-10-17", "Statement": body})


def _refused(fn) -> tuple[str, str]:
    """(code, message) ``fn`` raises; an unexpected success raises naming the response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _wait_gone(acc, evaluator_id: str, *, budget_s: float = 120.0) -> None:
    """Delete the evaluator and read until it is not found, so no key goes first."""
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
            raise AssertionError(f"evaluator still listed {budget_s}s after delete")
        time.sleep(2)


def _meta(acc, evaluator_id: str, *, budget_s: float = 180.0) -> dict:
    """Metadata once the evaluator is out of CREATING/UPDATING."""
    deadline = time.monotonic() + budget_s
    while True:
        meta = acc.get_evaluator(evaluatorId=evaluator_id, includedData="METADATA_ONLY")
        if meta["status"] not in ("CREATING", "UPDATING"):
            return meta
        if time.monotonic() > deadline:
            raise AssertionError(f"evaluator still {meta['status']!r} after {budget_s}s")
        time.sleep(2)


def _read_state(acc, evaluator_id: str) -> str:
    try:
        acc.get_evaluator(evaluatorId=evaluator_id, includedData="ALL_DATA")
        return "readable"
    except ClientError as exc:
        return exc.response["Error"]["Code"]


def _await_read(acc, evaluator_id: str, want: str, *, budget_s: float = 120.0) -> None:
    """Full reads until their outcome is ``want``; key policy changes apply eventually."""
    deadline = time.monotonic() + budget_s
    while True:
        got = _read_state(acc, evaluator_id)
        if got == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"full read stayed {got!r}, waiting for {want!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Rotating an evaluator to a second key needs Decrypt on the old one: while the old key's
    policy denies it the update is refused and the old key stays; lifting the deny lets it through.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/evaluations-encryption.html
    """
    kms = ctx.client("kms")
    acc = ctx.client("bedrock-agentcore-control")

    arns = {}
    for role in ("old", "new"):
        meta = kms.create_key(Description=f"sim2real {role} evaluator key",
                              Policy=_doc(ctx.account),
                              Tags=[{"TagKey": "sim2real", "TagValue": CHECK}])["KeyMetadata"]
        arns[role] = meta["Arn"]
        ctx.on_cleanup(_teardown(
            lambda kid=meta["KeyId"]:
                _schedule_key_deletion_checked(kms, KeyId=kid, PendingWindowInDays=7),
            "NotFoundException",
        ))

    name = ctx.unique_name("sim2real_rotdeny").replace("-", "_")[:48]
    made = acc.create_evaluator(
        evaluatorName=name, level="TRACE", kmsKeyArn=arns["old"], tags={"sim2real": CHECK},
        evaluatorConfig={"llmAsAJudge": {
            "instructions": _RUBRIC,
            "ratingScale": {"numerical": [
                {"value": 0.0, "label": "Drifts", "definition": "Answers something else"},
                {"value": 1.0, "label": "On scope", "definition": "Answers only what was asked"},
            ]},
            "modelConfig": {"bedrockEvaluatorModelConfig": {"modelId": "amazon.nova-lite-v1:0"}},
        }},
    )
    evaluator_id, evaluator_arn = made["evaluatorId"], made["evaluatorArn"]
    ctx.on_cleanup(_teardown(lambda: _wait_gone(acc, evaluator_id), "ResourceNotFoundException"))
    meta = _meta(acc, evaluator_id)
    assert meta["status"] == "ACTIVE", f"evaluator settled {meta['status']!r}"
    _await_read(acc, evaluator_id, "readable")

    kms.put_key_policy(KeyId=arns["old"], PolicyName="default",
                       Policy=_doc(ctx.account, evaluator_arn))
    # The full read being refused shows the deny is in force before the update is tried.
    _await_read(acc, evaluator_id, "AccessDeniedException")

    def rotate():
        return acc.update_evaluator(evaluatorId=evaluator_id, kmsKeyArn=arns["new"])

    code, message = _refused(rotate)
    old_lead = f"The caller does not have permission to use the KMS key: {arns['old']}."
    # The remainder names the calling principal and request ids.
    assert (code, message.split(" User: ", 1)[0]) == ("AccessDeniedException", old_lead), (
        f"rotation under the old key's deny gave {code!r}, "
        f"naming {'the old key' if arns['old'] in message else 'not the old key'}"
    )
    meta = _meta(acc, evaluator_id)
    assert meta["status"] == "ACTIVE", f"refused rotation left status {meta['status']!r}"
    assert meta.get("kmsKeyArn") == arns["old"], "refused rotation changed the evaluator's key"

    kms.put_key_policy(KeyId=arns["old"], PolicyName="default", Policy=_doc(ctx.account))
    _await_read(acc, evaluator_id, "readable")
    # A lifted deny can still bite a moment longer on the update path; bounded retry.
    for attempt in range(8):
        try:
            rotate()
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 16))
    meta = _meta(acc, evaluator_id)
    assert meta["status"] == "ACTIVE", f"rotation settled {meta['status']!r}"
    assert meta.get("kmsKeyArn") == arns["new"], "accepted rotation does not report the new key"
    _await_read(acc, evaluator_id, "readable")
    full = acc.get_evaluator(evaluatorId=evaluator_id, includedData="ALL_DATA")
    judge = full["evaluatorConfig"]["llmAsAJudge"]
    assert judge["instructions"] == _RUBRIC, f"rotated instructions read {judge['instructions']!r}"
    scale = [(p["value"], p["label"]) for p in judge["ratingScale"]["numerical"]]
    assert scale == [(0.0, "Drifts"), (1.0, "On scope")], f"rotated scale read {scale!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
