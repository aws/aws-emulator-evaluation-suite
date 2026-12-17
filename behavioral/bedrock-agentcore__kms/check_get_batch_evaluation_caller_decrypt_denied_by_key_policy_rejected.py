"""get-batch-evaluation-caller-decrypt-denied-by-key-policy-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-batch-evaluation-caller-decrypt-denied-by-key-policy-rejected"
GROUP = "kms-key-policy"
SERVICES = ["bedrock-agentcore", "kms"]

_TERMINAL = ("COMPLETED", "COMPLETED_WITH_ERRORS", "STOPPED", "FAILED")
_CONTEXT_KEY = "kms:EncryptionContext:aws:bedrock-agentcore:batchEvaluationArn"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _policy(ctx, *, deny_caller_decrypt: bool) -> str:
    """Account administration and the documented service grant, optionally denying account callers
    Decrypt under any batch evaluation's encryption context."""
    batch_arns = f"arn:aws:bedrock-agentcore:{ctx.region}:{ctx.account}:batch-evaluate/*"
    account = f"arn:aws:iam::{ctx.account}:root"
    statements = [
        {"Sid": "AccountAdministers", "Effect": "Allow", "Principal": {"AWS": account},
         "Action": "kms:*", "Resource": "*"},
        {"Sid": "AgentCoreWritesBatchOutput", "Effect": "Allow",
         "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
         "Action": ["kms:GenerateDataKey", "kms:Decrypt"], "Resource": "*",
         "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account},
                       "ArnLike": {"aws:SourceArn": batch_arns},
                       "StringLike": {_CONTEXT_KEY: batch_arns}}},
    ]
    if deny_caller_decrypt:
        statements.append(
            {"Sid": "AccountCallersMayNotDecryptBatchOutput", "Effect": "Deny",
             "Principal": {"AWS": account}, "Action": "kms:Decrypt", "Resource": "*",
             "Condition": {"StringLike": {_CONTEXT_KEY: batch_arns}}})
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


def _converge(probe, done, what: str, *, attempts: int = 10):
    """Call ``probe`` until ``done(result)``, backing off from 1 s, while a key policy change spreads."""
    delay, last = 1.0, None
    for _ in range(attempts):
        last = probe()
        if done(last):
            return last
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError(f"{what} did not happen after {attempts} reads; last={last!r}")


def _outcome(fn):
    """("ok", response) for an accepted call, (code, message) for a refused one."""
    try:
        return "ok", fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]


def _own_batches(agentcore, name: str) -> list:
    found, token = [], None
    while True:
        kwargs = {"maxResults": 100, **({"nextToken": token} if token else {})}
        page = agentcore.list_batch_evaluations(**kwargs)
        found += [b for b in page["batchEvaluations"] if b["batchEvaluationName"] == name]
        token = page.get("nextToken")
        if not token:
            return found


def _until_terminal(agentcore, batch_id: str, budget_s: float = 240.0) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        read = agentcore.get_batch_evaluation(batchEvaluationId=batch_id)
        if read["status"] in _TERMINAL:
            return read
        if time.monotonic() > deadline:
            raise AssertionError(f"batch evaluation still {read['status']!r} after {budget_s} s")
        time.sleep(2)


def _delete_batch(agentcore, batch_id: str) -> None:
    """Stop the batch, wait until it is terminal, delete it and wait until it is gone."""
    try:
        agentcore.stop_batch_evaluation(batchEvaluationId=batch_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("ConflictException", "ResourceNotFoundException"):
            raise
    try:
        _until_terminal(agentcore, batch_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    _teardown(lambda: agentcore.delete_batch_evaluation(batchEvaluationId=batch_id),
              "ResourceNotFoundException")()
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        try:
            agentcore.get_batch_evaluation(batchEvaluationId=batch_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("batch evaluation still readable 120 s after its delete")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """GetBatchEvaluation of a CMK-encrypted batch is refused while the key policy denies the caller
    Decrypt under the batch's encryption context, the batch still lists, and lifting the deny restores it.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/batch-evaluations-encryption.html
    """
    kms = ctx.client("kms")
    logs = ctx.client("logs")
    agentcore = ctx.client("bedrock-agentcore")

    key = kms.create_key(
        Description="sim2real batch evaluation read key",
        KeySpec="SYMMETRIC_DEFAULT",
        KeyUsage="ENCRYPT_DECRYPT",
        Policy=_policy(ctx, deny_caller_decrypt=False),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_arn = key["Arn"]
    ctx.on_cleanup(_teardown(
        lambda kid=key["KeyId"]: kms.schedule_key_deletion(KeyId=kid, PendingWindowInDays=7),
        "NotFoundException"))

    log_group = ctx.unique_name("/sim2real/agentcore-caller-decrypt")
    logs.create_log_group(logGroupName=log_group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=log_group),
                             "ResourceNotFoundException"))

    name = "".join(c for c in ctx.unique_name("sim2realcallerdecrypt") if c.isalnum())[:48]
    started = agentcore.start_batch_evaluation(
        batchEvaluationName=name,
        kmsKeyArn=key_arn,
        evaluators=[{"evaluatorId": "Builtin.Helpfulness"}],
        dataSourceConfig={"cloudWatchLogs": {
            "logGroupNames": [log_group], "serviceNames": ["sim2real-caller-decrypt"]}},
        tags={"sim2real": CHECK},
    )
    batch_id = started["batchEvaluationId"]
    ctx.on_cleanup(lambda bid=batch_id: _delete_batch(agentcore, bid))

    before = _until_terminal(agentcore, batch_id)
    assert before["kmsKeyArn"] == key_arn, (
        f"GetBatchEvaluation reports kmsKeyArn {before.get('kmsKeyArn')!r}, expected the check's key"
    )

    kms.put_key_policy(KeyId=key_arn, PolicyName="default",
                       Policy=_policy(ctx, deny_caller_decrypt=True))
    ctx.on_cleanup(lambda: kms.put_key_policy(KeyId=key_arn, PolicyName="default",
                                              Policy=_policy(ctx, deny_caller_decrypt=False)))

    expected = ("AccessDeniedException", "The caller does not have permission to use the KMS key: <key-arn>")
    code, message = _converge(
        lambda: _outcome(lambda: agentcore.get_batch_evaluation(batchEvaluationId=batch_id)),
        lambda r: r[0] != "ok", "a refused GetBatchEvaluation under the Decrypt deny")
    # The message names the check's own key; it is placed by shape.
    got = (code, message.replace(key_arn, "<key-arn>"))
    assert got == expected, f"GetBatchEvaluation under the caller Decrypt deny gave {got!r}, expected {expected!r}"

    listed = _own_batches(agentcore, name)
    assert [(b["batchEvaluationId"], b["status"]) for b in listed] == [(batch_id, before["status"])], (
        f"ListBatchEvaluations under the deny shows {[(b['batchEvaluationName'], b['status']) for b in listed]!r}, "
        f"expected the one batch in status {before['status']!r}"
    )

    kms.put_key_policy(KeyId=key_arn, PolicyName="default",
                       Policy=_policy(ctx, deny_caller_decrypt=False))
    _, after = _converge(
        lambda: _outcome(lambda: agentcore.get_batch_evaluation(batchEvaluationId=batch_id)),
        lambda r: r[0] == "ok", "a readable batch evaluation once the deny was lifted")
    assert (after["batchEvaluationId"], after["status"], after["kmsKeyArn"]) == (
        batch_id, before["status"], key_arn), (
        f"after the deny was lifted GetBatchEvaluation returned status {after['status']!r} and "
        f"kmsKeyArn {after.get('kmsKeyArn')!r}, expected {before['status']!r} and the check's key"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
